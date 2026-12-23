# How the engine works

This is a map of the code for someone reading it for the first time: what the engine computes,
how the packages divide the work, and the rules the tests hold them to.

## What it computes

A trust policy is read into **grants**, and so are a federated identity credential, a workload
identity pool provider, and a member of an allow policy's binding met with a provider of its
pool. A grant says that tokens from one issuer, whose claims satisfy some constraints, may
assume the target, sign in as it, obtain a federated token through it or act as it.
The constraints are held as an **admitted set**: a union of terms, each term a conjunction of
one set of values per claim. Each per-claim set is built from five kinds of node:

| Node | Meaning |
|---|---|
| `Exact` | the claim equals one value |
| `Glob` | the claim matches a pattern, with AWS's `*` and `?` |
| `Any` | the claim is not constrained |
| `None` | no value satisfies the constraint |
| `Unknown` | a constraint exists and could not be evaluated |

`Meet` is AND, within a statement; `Join` is OR, across statements and across the values of one
condition. `Unknown` is the top of the lattice with a record of why: it absorbs under `Join`,
because an alternative that was not evaluated could admit anything, and it is the identity
under `Meet`, because a conjunct that was not evaluated could only have narrowed. So an
unevaluated constraint reaches the answer by arithmetic, and by the lattice's laws, which the
property tests check, it can only widen what is reported. The one place where Unknown has to point the other way is a Deny:
a Deny the parser cannot fully evaluate is not subtracted from the admitted set, and the answer says so.
What such a Deny may leave of an Allow of any AWS principal is read in its ring instead: the
accounts or organizations it spares, or unknown where it may refuse nearly every caller.
A Principal that names one IAM role or user holds its id, and a condition on `aws:PrincipalArn` a name:
an account can rename a user, and make a role or a user again under the same name. So a Deny whose
Principal is one role or user closes only an Allow whose Principal is that same one, and whoever would
get in under a new name, or by being made again under the same one, is never said to be kept out. A role
cannot be renamed, so a Deny of its name under `StringEquals` or `StringLike` closes an Allow whose
Principal is that role.

`Contains` is exact for every set, so the lattice laws are checked by property tests.
`IsEmpty` and `IsTop` answer true only when they can prove it; whether two patterns share a
string is one of the questions they leave undecided, and undecided never reads as empty.

From the admitted set the engine builds a **witness**, a token the grant admits, and places the
grant in a **ring**: anyone at all, anyone on the issuing platform, a named outsider, your
pipelines, or your people. A grant's place is the nearest ring guaranteed to hold every
identity able to present a token it admits. Each term of the admitted set is placed on its own,
and the grant takes the outermost. The place is exact or unknown apart from whether the set is
exact: a place is exact when it follows from facts the census verified and from constraints
read exactly, and no constraint left unread could move it nearer. A condition on a key of
AWS's request context that the engine does not evaluate, `aws:SourceAccount` say, leaves a
platform place unknown, since such a key can name the account a request comes from. On a Google
Cloud door, a grant that rests on a role whose permissions were not read, on a role that lets
the member attach the account to a resource and act as it no other way, on a condition hidden
behind the role's name, on a condition the engine does not evaluate, or on a member that names
the provider's pool only on a reading Google's pages do not settle is placed, but never as exact,
since the binding may not let the member in at all.

What an answer is about is a **door**: an AWS role, an Entra application, agentIdentityBlueprint
or user-assigned managed identity, an application another organisation registered, from its
service principal in an Entra tenant, a Google Cloud workload identity pool's providers, and, from a
project's bundle, a service account, or a resource whose own allow policy binds a pool's principal or anyone: the
project, a folder, the organisation, or a resource Cloud Asset's search found; a container whose
own policy Google refused is such a door too, answered as not known, since the policy may bind
one. An agentIdentityBlueprint is an application, and is answered as one; its door also says
what its credentials open beside it, every agentIdentity it created and each one's agentUser
account, and an application whose being one was not read says that it may be. Another
organisation's application is got in through the credentials on its application object, in the
tenant it is registered in, which no read of yours reaches: that tenant is placed as a named
outsider where Graph names it and says the principal is an application's, and anyone otherwise,
and what the application was granted in your tenant, its application permissions and its
delegated scopes, is said beside its answer, moving no one in or out of its rings. A Google Cloud
door is answered in at most 512 grants, and a project's doors in at most
32 MB of answers in all; a door past either is not answered, and its answer says which bound and
why. A **fix** that
shuts a population out is proven only where the engine answered the door again with the change
made and every check held: for a trust policy, an edit to its bytes; for an Entra door whose
credentials were all read whole, deleting a credential; for a Google Cloud door whose policies and
pools were all read whole, and none of whose members outside federation can stand for a service
account, whose own callers the engine does not follow, removing a member from its binding, every
other member bound again from its own bytes. What the engine proves is what the door admits from
the change on, so a proven fix to an Entra or a Google Cloud door ends on what the change leaves
working. On an Entra credential and a Google Cloud service account, a token or session issued
before the change keeps working until it expires, which the engine models nowhere, and the fix
ends on "Tokens and sessions issued before the change keep working until they expire." On a
Google Cloud resource, IAM checks the allow policy at
each request, so the fix ends on when a federated token issued before the change is no longer let
in: once the change has propagated, which Google says takes "typically 2 minutes, potentially 7
minutes or longer"; a token minted with the role before then keeps working until it expires. Any
other fix is named in words, or says why none can be.

## The packages

| Path | What it holds |
|---|---|
| `internal/eval` | The lattice: per-claim sets, admitted sets, `Meet`, `Join`, containment and witnesses. |
| `internal/trust` | The provider-neutral grant: issuer, effect, admitted set, and the caveats and anomalies a reader recorded. Its conformance suite writes each trust relationship in every cloud's syntax, and the AWS, Azure and Google readers must each parse it to the grant the case expects. |
| `internal/parse/aws` | AWS role trust policies into grants. The reader the command uses unless told otherwise. |
| `internal/parse/azure` | Microsoft Entra federated identity credentials, classic and flexible, from Microsoft Graph or Azure Resource Manager. The command reads them with `--dialect azure` and in an Entra tenant's bundle. |
| `internal/parse/gcp` | Google Cloud workload identity pool providers, their CEL attribute conditions, and the IAM policy members that bind them. The command reads providers with `--dialect gcp`, which answers who can obtain a federated token through them and not what that token reaches, since no allow policy is read with them; and a project's bundle, whose service accounts, and whose resources that bind a pool's principal, it answers from their allow policies and the providers of their members' pools. A role Google renamed `_withcond_` is read as a binding whose condition was not read, holding unconditionally; a provider named by its project's ID is placed by the project's number where the bundle read it; and a member on `attribute.aws_role` under Google's default mapping for AWS providers is read as the ARNs that mapping gives its value, by Google's definition of `extract`. |
| `internal/parse/terraform` | The JSON of `terraform show -json`, for a plan or a state, into the grants the cloud readers produce. |
| `internal/parse/casefold` | Case folding generated from Unicode 17.0.0's `CaseFolding.txt`. |
| `internal/registry` | What the engine knows about each issuer, read from the census module `github.com/CloudArq-net/issuers`. |
| `internal/ring` | The placement of each grant in a ring. |
| `internal/join` | Links between grants on two different targets that admit a common identity, read by any of the parsers. The command does not use it. |
| `internal/evidence` | The provenance record a grant carries: the call or the read that produced it, with the response verbatim and a status in which a denied call is a value. The readers build one for each document they are handed. Nothing in the engine calls a cloud API; the collector does. |
| `internal/report` | The answer, as JSON and as text, and the findings of a collector's bundle. Every sentence of an answer is composed here. |
| `cmd/cloudarq` | The command. |
| `internal/collect` | The collector, `cloudarq-collect`, a Go module of its own, which the engine's module does not import: it reads an AWS account, an Entra tenant or a Google Cloud project, read-only, and writes one bundle, which `cloudarq admits --bundle` answers for an AWS account, an Entra tenant and a Google Cloud project. Of an Entra tenant it also keeps the service principal of each application another organisation registered, with the application permissions and delegated permission grants it holds there, counting every other principal by its kind, and each subscription's Azure Lighthouse delegations, each principal of a managing tenant kept as a number within its definition, which the engine does not read; no grant made for one user names that user. Signed in as an application, it reads an Entra tenant with an Azure role of ten read actions and a set of Microsoft Graph application permissions, both in the README, and a test holds every call it makes of Resource Manager and Graph to them. |
| `web/wasm` | The WebAssembly entry, built with TinyGo; `web/wasm/native` renders the same answers natively so the two builds can be compared byte for byte. |
| `web/engine` | The JavaScript loader for the WebAssembly engine, its tests, the differential against the native build, and `build.sh`, which builds the module and runs them. |
| `test/arch` | Tests of the code's structure: the pure packages' imports, the use of Unicode tables, the Go version CI installs, and the pins of the CI workflows. |
| `testdata/` | The corpus: documents, each with the answer expected of it and a rationale that quotes the vendor documentation the answer rests on. |

## Rules the tests hold

- **Nothing the engine cannot read narrows an answer.** A construct a reader does not model
  becomes `Unknown` on the claim it constrains, with a caveat and an anomaly whose sentence
  names it. In the AWS reader, a statement is never dropped, and a principal it cannot model
  still yields a grant.
- **The pure packages do no IO.** `eval`, `join`, `parse`, `registry`, `report`, `ring` and
  `trust` import none of `net`, `os`, `os/exec`, `syscall`, `golang.org/x/sys`, `bufio`,
  `database/sql`, `math/rand`, `math/rand/v2`, `crypto/rand`, `hash/maphash` or a cloud SDK,
  directly or through another package (`make purity`). The walk stops at `encoding/json`,
  `fmt`, `crypto/sha256` and `time`: they reach `os`, and do IO only on a file or connection
  they are handed, which no pure package hands them.
- **People inside policies are never printed.** The engine writes every member of a Google
  Cloud allow policy it prints through the strip the collector writes it through, a file kept
  twice, once in `internal/report` and once in `internal/collect/gcp`, which `test/arch` holds to
  one text; a test plants people of every kind in a bundle written by hand and finds none in the
  text, the findings or what `--explain` prints.
- **Identical input gives identical bytes.** The determinism tests compare outputs across fresh
  processes, where Go's map iteration order differs (`make determinism`).
- **Four packages have every statement covered.** `make cover` fails if a statement of `eval`,
  `trust`, `parse` or `ring` is not run by their tests.
- **Case is folded from data.** AWS compares action names and condition keys without regard to
  case and documents no folding beyond ASCII, so a letter is read as every letter Unicode's case
  folding relates it to. The tables come from `CaseFolding.txt`, not from the Go standard
  library, whose Unicode version depends on the Go release; a test in `test/arch` fails when
  the module's non-test code reads the standard library's tables.
- **Facts about issuers are data.** No issuer host name is written in the AWS reader. The claims
  that name a tenant, the forms a subject takes and the condition keys AWS documents for an
  issuer come from the census module; an issuer it does not describe gets the widest reading.
- **Input is bounded.** A policy is read up to 256 KiB and a token up to 16 KiB, well above the
  8,192 characters AWS accepts for a role trust policy.

## AWS behaviour the corpus covers

Each of these changes an answer silently when it is read wrongly, and each has a case under
`testdata/policies/` with a rationale that quotes AWS:

1. `ForAllValues:` passes when the key is absent (`05-forallvalues-vacuous`).
2. `IfExists` makes a condition pass when its key is absent (`06-ifexists-vacuous`).
3. `Null` takes the string `"true"` to mean the key must be absent (`07-null-polarity`).
4. A condition key written twice in one operator block: a JSON decoder keeps one, and the
   deployed policy may carry either, so the engine finds the repeat in the bytes and leaves the
   claim unconstrained, with a note (`04-duplicate-condition-key`).
5. Condition keys are compared without regard to case; `StringEquals` values are not
   (`03-key-case-value-case`).
6. A policy variable makes the admitted set depend on the caller, so it is not read as a fixed
   value (`10-policy-variable`); in a document without `"Version": "2012-10-17"`, AWS reads it
   as literal text, and so does the engine, with a note saying so
   (`21-variable-read-as-text`).
7. In `StringLike`, `*` matches any characters, `/` and `:` included (`08-stringlike-wildcards`).

## The WebAssembly build

`web/wasm` is the engine as a WebAssembly module. With TinyGo 0.42.0:

```sh
tinygo build -o cloudarq.wasm -target web/wasm/target.json -buildmode=c-shared \
  -scheduler=none -opt=z -no-debug -panic=trap ./web/wasm
```

`target.json` is TinyGo's `wasm` target with a 1 MiB stack, because the readers recurse once
per level of nesting. The module is a library: start it with the `wasm_exec.js` in TinyGo's
`targets` directory, whose `run` initialises it and returns. It exports `reserve`, `admits`,
`explain`, `findings`, `remark`, `fixed` and `answerAt`. A caller reserves room for its input,
writes its parts one after another, calls one of the five that answer with the length of each
part, and reads as many bytes as it returns from `answerAt()`:

- `admits(policyLength)` and `explain(policyLength, tokenLength)` read a policy, and for
  `explain` the token after it. The answer is the JSON `cloudarq admits --json` prints for the
  same policy and token, without `--owner`, byte for byte but for the newline the command ends
  its output with.
- `findings(bundleLength, ownersLength)` reads a bundle `cloudarq-collect` wrote and the owners
  declared as yours, one a line, and answers every role in it as `cloudarq.findings/v1`.
- `remark(answerLength, ownersLength, engineLength)` reads one role's answer a scan kept, the
  owners declared now and the engine that scan's findings name, and answers that role again for
  those owners, or why it declines to.
- `fixed(bundleLength, ownersLength, roleLength, start, end)` reads a bundle, the owners and one
  role's ARN, and answers with that role's trust policy with the principal written at bytes
  `[start, end)` removed, or why it is not given.

The module reads AWS trust policies and AWS accounts' bundles alone: TinyGo builds it without the
files that answer Microsoft Entra's credentials and Google Cloud's providers and projects.

`web/engine/engine.ts` does those steps for a caller. `loadEngine` takes a compiled module and
returns an object with `admits`, `explain`, `findings`, `remark` and `fixed`, each returning the
JSON as a string; it writes nothing to `globalThis`, and it replaces an instance that trapped or whose
memory grew past a bound, so the next call meets a live engine. `answer.ts` holds the types of
the JSON. `wasm_exec.js` is TinyGo 0.42.0's, vendored unchanged below a first line that records
its digest.

`web/engine/build.sh` builds the module and checks it: its size against a budget of 410,000
bytes compressed with brotli, the loader's tests, and a differential that runs the policies
under `testdata/policies` and `testdata/grants` and a set of generated documents through the
WebAssembly engine and the native one and requires the same bytes from both, for `admits` and
for `explain`. It also builds the tests of `internal/registry` with TinyGo for wasip1 and runs
them under Node's WASI, since a lookup the native build keeps on the stack can allocate on the
WebAssembly heap. It needs TinyGo, Binaryen's `wasm-opt`, `brotli` and Node. `make size`, a part
of `make check`, builds the module alone and holds it to the budget.

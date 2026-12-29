# CloudArq

CloudArq reads an AWS IAM role's trust policy and prints who can assume the role. It reads the
federated identity credentials of a Microsoft Entra application or user-assigned managed
identity the same way, and prints who can sign in as it through them. It reads the providers of
a Google Cloud workload identity pool too, and prints who can obtain a federated token through
them, and from a Google Cloud project's bundle, who can act as each of its service accounts, and
who can hold a role on each of its resources that binds a pool's principal, through workload
identity federation. For each grant it gives the set of tokens the grant
admits, how far from you the people holding those tokens are, and one token the grant accepts.
It works offline: the command links no networking package and reads nothing but the file it is
given.

When a condition is one the engine cannot evaluate, it says so: the claim is marked
`not evaluated`, and the set printed is an upper bound. Each grant states two things apart.
Its admitted set is exact or an upper bound. Its ring is exact or unknown, and a ring can be
exact over an upper-bound set when no condition left unread could move it nearer: a grant on
one EKS cluster's issuer is placed with that cluster whatever its unread `aud` condition
says (`testdata/rings/25-eks-cluster`). A condition the engine could not read is designed
never to narrow the admitted set: on an Allow, the claim it names is read as unconstrained, and
a Deny that cannot be evaluated is not subtracted, with a note saying so. Such a Deny may still
move the ring of an Allow of any AWS principal: to the accounts or organizations it spares, or,
where it may refuse nearly every caller and whom it spares is not read, to unknown. It makes no
answer more certain than the Allow alone does: where the Allow holds its callers to accounts or
organizations, or has a condition the engine did not read, whom only the Deny spares is never said
to get in for certain. A Principal that names one role or user by its ARN is read as that one, and a
condition on `aws:PrincipalArn` as a name: whoever would get in under a new name, or by being made
again under the same one, is never said to be kept out
(`testdata/policies/33-kept-out-by-a-name.json`). A role cannot be renamed, so a Deny of its name
under `StringEquals` or `StringLike` closes an Allow whose Principal is that role. The property tests
in `internal/parse/aws`, `internal/ring` and `internal/report` check it on generated policies.

## Install

```sh
go install github.com/CloudArq-net/cloudarq/cmd/cloudarq@latest
```

Or download the binary for your machine from the release page.

The module needs Go 1.24.13 or later. Its `toolchain` line names Go 1.27.1, the version the
tests run on, and the `go` command downloads that toolchain when the local one is older, unless
`GOTOOLCHAIN` is set otherwise. `cloudarq version` prints the module version the binary was
built from.

## Example

This policy has two statements. The first admits GitHub Actions tokens from one branch of
`acme/infra`. The second is meant to admit every repository of the `acme` organisation:

```json
"StringLike": {
  "token.actions.githubusercontent.com:sub": "repo:acme*"
}
```

```text
$ cloudarq admits trust-policy.json
read as an aws trust policy · version 2012-10-17 · 1027 bytes · 35 lines · 2 statements
sha256 37c6d52ed599c90229fd8aaabbf38ffb44c5bb73ec196a24cb230a79d011ed37

Anyone on GitHub can assume this role.

  Anyone            exact           No grant is placed with people who have no account anywhere.
  Anyone on GitHub  exact  grant 2  Anyone on GitHub can assume this role; no condition confines its tokens to one owner.
  A named outsider  exact  grant 1  github:acme can assume this role and is not declared as yours.
  Your pipelines    exact           No grant is confined to owners declared as yours.
  Your people       exact           No grant trusts a SAML provider declared as yours.

github:acme: its name may pass to another owner.
Each of these can narrow the rings and was not read: the organisation's resource control policies and this account's identity providers.

web-identity/owner-left-open · Anyone on GitHub can assume this role; no condition confines its tokens to one owner.

grant 1 of 2 · statement[0] "DeployFromMain" · Allow · https://token.actions.githubusercontent.com · outsider · exact
This role admits any token from token.actions.githubusercontent.com whose aud is sts.amazonaws.com and whose sub is repo:acme/infra:ref:refs/heads/main.
…
grant 2 of 2 · statement[1] "PreviewFromAcmeRepositories" · Allow · https://token.actions.githubusercontent.com · platform · exact
This role admits any token from token.actions.githubusercontent.com whose aud is sts.amazonaws.com and whose sub matches repo:acme*.
Who holds those identities now is not computed here: no network request is made.

CLAIM            ADMITS               IN WORDS · AS WRITTEN
aud              "sts.amazonaws.com"  exactly this audience · line 27 StringEquals
sub              like:"repo:acme*"    any subject beginning repo:acme · line 30 StringLike
any other claim  any                  unconstrained · no condition names it

a token this grant admits
  {
    "iss": "https://token.actions.githubusercontent.com",
    "aud": "sts.amazonaws.com",
    "sub": "repo:acme"
  }
…
```

In `StringLike`, `*` matches any run of characters, `-` and `/` included, so `repo:acme*` also
admits every repository of an organisation whose name begins with `acme`. `--token` checks one
token against every grant, claim by claim:

```text
$ cloudarq admits trust-policy.json --token '{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme-evil/x:ref:refs/heads/main"}'
token · 3 claims · read as a payload
Admitted by grant 2.
Grant 1 rejects it on sub; grant 2 admits it.
…
grant 2 of 2 · statement[1] "PreviewFromAcmeRepositories" · Allow · https://token.actions.githubusercontent.com · platform · exact
Admitted by grant 2.
Every claim grant 2 names is satisfied: aud and sub.

CLAIM  THE TOKEN                                    THE GRANT ADMITS                             RESULT
iss    https://token.actions.githubusercontent.com  https://token.actions.githubusercontent.com  satisfies
aud    sts.amazonaws.com                            "sts.amazonaws.com"                          satisfies
sub    repo:acme-evil/x:ref:refs/heads/main         like:"repo:acme*"                            satisfies
```

`--owner` declares an owner as yours, and the grant pinned to it moves from *a named outsider*
to *your pipelines*:

```text
$ cloudarq admits trust-policy.json --owner github:acme
…
  A named outsider  exact           No grant is placed with a named outsider.
  Your pipelines    exact  grant 1  github:acme, declared as yours, can assume this role.
```

A condition the engine does not evaluate. In the engine's words, "ForAllValues:StringLike on sub
passes when the claim is absent, so it does not restrict what it looks like it restricts":

```text
$ cloudarq admits unread.json
…
  Anyone on GitHub  unknown  grant 1  Anyone on GitHub could assume this role; one of its conditions was not read.
…
This role admits any token from token.actions.githubusercontent.com whose aud is sts.amazonaws.com and whose sub was not evaluated, so the set shown is an upper bound.
The set shown is an upper bound, not the set: a token not excluded here may still be refused by AWS.

CLAIM            ADMITS                        IN WORDS · AS WRITTEN
aud              "sts.amazonaws.com"           exactly this audience · line 13 StringEquals
sub              ?("ForAllValues:StringLike")  not evaluated · note 1 · line 16 ForAllValues:StringLike
```

Both policies are in the test corpus: `testdata/rings/01-branch-pin-and-owner-prefix/aws.json`
and `testdata/rings/31-unread-subject/aws.json`, each beside a rationale that quotes the AWS
documentation its expected answer rests on.

## Usage

```text
cloudarq admits <file|-> [flags]
cloudarq admits --dialect azure <file|-> [--owner <o>]... [--owners <f>]... [--json] [--explain]
cloudarq admits --dialect gcp <file|-> [--owner <o>]... [--owners <f>]... [--json] [--explain]
cloudarq admits --bundle <file|-> [--owner <o>]... [--owners <f>]... [--json]
cloudarq admits <any form above> [--fail-on <ring>] [--fail-on-unknown]
cloudarq oracle write <directory> --out <file> [--max-calls <n>]
cloudarq oracle score <calls> <replies>
cloudarq version
```

`-` reads the document from standard input. The flags, as `cloudarq` run with no arguments
prints them:

```text
  --json         print the answer as the versioned JSON schema instead
  --owner <o>    declare an owner as yours, as github:acme, github:@123456,
                 aws:111122223333, saml:<provider ARN>, issuer:<issuer
                 URL>, or terraform:acme for an organization at
                 app.terraform.io; repeat it for each. An owner nobody
                 declared is a named outsider, and one the engine does not
                 read is refused with exit code 2. Written after not:, as
                 not:aws:111122223333, it answers that the owner is not
                 yours, whatever else would make it yours: a named
                 outsider, a SAML provider's sign-ins too, not known. not: of
                 the account a bundle was read from, or of a provider its
                 IAM Identity Center roles trust, is refused with exit
                 code 2 too
  --owners <f>   declare as yours the owners in the file f, one a line,
                 each taken or refused as --owner takes or refuses it; a
                 blank line declares nothing. Beside --owner, or given
                 again, every owner of each is declared. A path such as
                 /dev/fd/3 reads a descriptor the command inherited, so
                 the owners need not be on the command line
  --token <t>    read a token, decoded payload or whole, and print for each
                 grant whether it is admitted and why
  --narrow <n>   narrow a way in of your own to the runs you name, as
                 <grant>[.<population>]=<claim>:<value>, the grant and its
                 population numbered as the answer numbers them: for
                 GitHub's tokens, environment:<name> or ref:<git ref>, as
                 1=environment:prod; and, before one of them and a comma,
                 repository:<owner>/<repository>, as
                 1=repository:acme/app,environment:prod, where the way in
                 lets in any repository of the owner. The value is
                 everything after the claim's first colon, commas
                 included. The engine adds those conditions under
                 StringEquals to the statement, proves on the policy
                 read again that it lets in no run it did not, and prints
                 the edit after the answer, or why it is not proven;
                 repeat it for each population, and each is proven alone,
                 on the policy as it is now: make one, then ask again for
                 the next. It takes no --bundle, --token or --dialect but
                 aws
  --explain      print on standard error what the command reads and calls
                 before it answers; after it, for each grant, who it lets
                 in, how its statement, credential, provider or member
                 lets them in, what is asked of their owners and how to
                 shut them out, with, for a trust policy, the principal as
                 written and the digest of the policy a proven fix leaves,
                 since a proven fix to an Entra credential or to a Google
                 Cloud binding is made in that cloud and leaves no
                 document; and, when a ring's place rests on the engine's
                 reading of AWS's documentation, the sentences it read
  --no-color     never mark the output; NO_COLOR in the environment does
                 the same, and a pipe is never marked
  --dialect <d>  read the document as aws, an AWS trust policy, which is
                 the default; as azure, the Microsoft Entra federated
                 identity credentials of one application or user-assigned
                 managed identity, one or a list, as Microsoft Graph or
                 Azure Resource Manager returns them; or as gcp, the
                 providers of one Google Cloud workload identity pool, one
                 or a list, as Google's IAM API returns them with no page
                 after. --token takes no --dialect but aws, since a token
                 is explained against an AWS trust policy only, and
                 --bundle takes no --dialect, since a bundle names its own
                 provider
  --fail-on <ring>
                 exit 3 when a grant is admitted at this ring or beyond
                 it: anyone, platform, outsider, yours or people, given
                 once. A grant on the line of SAML sign-ins counts as
                 anyone, and so does a SAML provider answered as not
                 yours, since the answer says whose it is and not whom it
                 signs in; so do a ring of anyone the answer leaves not
                 ruled out, and a bundle whose list of roles or doors
                 was refused or capped: a Google Cloud project without
                 Cloud Asset read fails every --fail-on until that read
                 is granted. An Entra list of subscriptions capped or
                 refused after its first page stays partial and is not
                 counted. A condition the engine did not evaluate is
                 already placed at the widest ring it could reach. A
                 grant to a cloud service meets no ring, since who may
                 make the service act is not in the document: a service
                 whose callers are wide open passes --fail-on, and only
                 --fail-on-unknown fails on it. IAM Roles Anywhere,
                 which hands the session to whoever holds a certificate,
                 and "*" for every service count as anyone. Your own
                 people, an IAM Identity Center role's or a SAML
                 provider declared as yours, meet the ring of people and
                 none beyond it. The answer written is the same. It
                 takes no --token beside it
  --fail-on-unknown
                 exit 3 when an admitted grant's place is not exact,
                 whatever its ring, a grant to a cloud service or to SAML
                 sign-ins included; when the answer places nobody and
                 says who gets in is not known, as of a document with no
                 statement; and, with --bundle, when the collector was
                 refused or capped, or noted what it does not read, as
                 every Entra and Google Cloud bundle notes, so it fails
                 on every such bundle. It takes no --token beside it
  --bundle <f>   read a bundle cloudarq-collect wrote and answer every door
                 in it: each role of an AWS account as admits answers its
                 trust policy, with the account the bundle was read from,
                 and any SAML provider its IAM Identity Center roles trust,
                 recognised as yours; each application and managed
                 identity of an Entra tenant from its federated identity
                 credentials, deleting one proven only where every one was
                 read whole, and those Microsoft refused or capped as not
                 known, and each other organisation's application from the
                 tenant it is registered in, beside what it was granted in
                 this one; and each service account of a Google Cloud
                 project, who can act as it through workload identity
                 federation, and each resource whose allow policy binds a
                 pool's principal or anyone, who can hold a role on it
                 that way, from the allow policies that apply to it and
                 the providers of its members' pools, removing a member
                 from a binding proven only where every one of these was
                 read whole, and a door not read whole as not known; with
                 --json, print them as findings, cloudarq.findings/v1
```

These are the exit codes of `cloudarq admits`; `cloudarq-collect` has its own, below, where 3 means
a bundle written in part. With no gate set, the exit code says whether the question was answered,
never what the answer was. `--fail-on` and `--fail-on-unknown` set a gate: the ring is your
threshold, not the command's ranking, and the answer written is the same answer.

| Code | Meaning |
|---|---|
| 0 | The question was answered, whatever the answer. With no gate set, a policy that admits anyone exits 0. |
| 1 | An input was not read: the file could not be opened, the document or the token was not what it claimed to be, or the owners declared were past what the engine reads. The reason goes to standard error, and the answer to standard output whenever the engine was given bytes at all. |
| 2 | The command line was not understood, including an `--owner` the engine does not read, alone or beside the other owners or what a bundle recognises, an `--owners` file the command cannot read or that holds such an owner, and a `--narrow` that names no population of the answer. No answer is written. |
| 3 | The question was answered, and the answer met the gate: a grant admitted at the `--fail-on` ring or beyond it, or, with `--fail-on-unknown`, one whose place is not exact. Never without one of the two flags. Exit 1 and 2 come before it. |

In CI, fail the job when a role of the account lets in anyone but your own accounts (the account
the bundle was read from is yours; declare the others with `--owner`):

```sh
cloudarq-collect aws > account.json || [ $? -eq 3 ]
cloudarq admits --bundle account.json --fail-on outsider \
  --owner aws:111122223333
```

A partial read, `cloudarq-collect`'s exit 3, still writes the bundle, and the gate then runs on what
was read; `--fail-on-unknown` fails on what the collector was refused or capped, and on the note
every Entra and Google Cloud bundle carries of what it does not read, so it fails on every such
bundle. A bundle whose list of roles, applications, service principals, managed identities or
service accounts, or whose Cloud Asset search of a project's resources, was refused or capped may
lack any role or door at all, so it fails every `--fail-on`: a Google Cloud project without Cloud
Asset read fails the gate until that read is granted. An Entra list of subscriptions capped or
refused after its first page stays partial and is not counted.

A grant on the line of SAML sign-ins holds no one the document names, so the gate counts it as
`anyone`. A grant to a cloud service is read in full, and who may make the service act is not in the
document, so it counts as not exact and meets no ring: a service whose callers are wide open passes
`--fail-on`, and only `--fail-on-unknown` fails on it. IAM Roles Anywhere hands the session to
whoever holds a certificate its trust anchor accepts, and `"*"` admits every service, so both count
as `anyone`. Your own people, let in through an IAM Identity Center role or a SAML provider declared
as yours, meet the ring of people and none beyond it, and are not exact. A ring of anyone the answer
marks as not ruled out for another reason, such as a door not read whole, counts as `anyone`. A
condition the engine did not evaluate is already placed at the widest ring it could reach, and as
not exact, so it is never a pass. A document that places nobody and says who gets in is not known,
such as one with no statement, meets no ring and fails `--fail-on-unknown`. `--fail-on` is given
once; a second one is refused with exit 2.

`--json` prints the same answer as JSON whose first member is `"v": 1`. `v` changes only when a
field is removed or renamed, or a field's meaning changes. New fields, and new values of an
existing field, arrive under the same `v`; a consumer should ignore fields it does not know and
read a value it does not know as unknown, never as clean. An answer read with `--dialect azure`
is `"v": 2` and ends with `"dialect": "azure"`: its statements are the credentials, each `sid` a
credential's name, and a proven fix a change made in Entra, which is not what those members mean
in `v` 1. An answer read with `--dialect gcp` is `"v": 2` too, and ends with `"pool"`, the pool
its providers are of, and `"dialect": "gcp"`: its statements are the providers, each `sid` a
provider's name, and its `bounds` name what can narrow who obtains a federated token, never what
that token reaches, which `pool` says in words. A door's answer in a Google Cloud project's
findings, a service account's or a resource's, is `"v": 2` and ends with `"dialect": "gcp"` too:
its document is the bundle, its statements the members of the door's bindings, each `sid` a member
as the policy writes it, a proven fix the removal of a member from its binding, made in Google
Cloud and carrying no `edit`, and it adds `"bindings"`, where each grant comes from, and
`"outside"`, the members that are no workload identity pool's principal. A vendor's door's answer
in an Entra tenant's findings is `"v": 2` and ends with `"dialect": "azure"`: its document is the
vendor's service principal as the bundle writes it, its one statement that whole principal, whose
`sid` is its appId, and its one grant the credentials on its application object, in the tenant it
is registered in, which no read of yours reaches. An answer with no `dialect` read an AWS trust
policy. A population's `fix` carries `narrow` only where `--narrow` named that population: a fix
of its own, whose proven `edit` has `removes` empty and `adds` what it writes: `conditions`, each
key the edit writes with its `value`, in the order the edit writes them, under `operator`, with
the `offset`, `length` and `text` that make the narrowed policy from your own file.

A grant's `notes` hold its caveats and its anomalies, each anomaly named by its `anomaly`. Three
of the values:

- `wildcard-is-literal`: a value on `sub` under `StringEquals`, with or without a set prefix or
  `IfExists`, writes a `*` or a `?`, which AWS compares as the character, not as a wildcard, so
  only a subject that is exactly that text matches; `StringLike` is the operator that reads them
  as wildcards. A `${*}` or a `${?}` writes the character on purpose and is not noted.
- `empty-audience`: a value of `""` on `aud` under `StringEquals` or `StringLike`, which no token
  AWS accepts carries, since a token's audience must match a client ID of the role's OpenID
  Connect provider, which AWS gives as 1 to 255 characters long, or, for an identity pool, the
  pool's ID. The value is left out of what the grant admits; alone it admits nobody. The note is
  given only for an issuer read through an IAM OpenID Connect provider and for an identity pool;
  Google, Facebook and Amazon keep `""` as a value, with no note.
- `no-identity-provider-control`: an Allow on GitHub's issuer whose statement tests neither `sub`
  nor `job_workflow_ref`, or has no condition. IAM refuses to create or update such a trust policy
  and does not check one that already existed, so the statement is one IAM would not save today.
  On another issuer the census records the check for, the keys are the census's. The note places
  nothing.

### Narrowing your own code's way in

The engine never tells you how to shut out a way in placed as yours: the one edit it makes to a
trust policy removes a principal, and that would shut your own pipelines out. To narrow one, name
who should get in. For GitHub's tokens that is an environment, or a ref, a branch or a tag:

```text
cloudarq admits role.json --owner github:acme --narrow 1=environment:prod
```

`1` is the grant, as the answer numbers it, and `1.2` would be its second population. The engine
adds `"token.actions.githubusercontent.com:environment": "prod"` under `StringEquals` to that
grant's statement. Where a `StringEquals` block names the key with a list holding `prod`, it
replaces the list with `prod`. It changes no other byte. It reads the narrowed policy again with
the same owners, and says the edit only where it proves that every other grant is as it was, that
the narrowed grant lets in no token it did not and none whose `environment` is not `prod`, a run
with no environment included, and that the narrowed grant's set is exact. It then says, by name,
what the edit shuts out, the headline the answer opens on after it, and the digest of the policy
it leaves. Otherwise it says which check refused it. It never replaces `sub`: GitHub writes the
branch form of `sub` only for a job that uses no environment. For the same reason it says the edit
only where a run whose token writes `sub` in GitHub's default form gets in before and after it:
`repo:<owner>/<repository>:environment:<name>` for a job that uses an environment,
`repo:<owner>/<repository>:pull_request` for one a pull request started that uses none, and
`repo:<owner>/<repository>:ref:<ref>` for any other. GitHub's documentation writes `pull_request`
"when the workflow is triggered by a pull request event" and does not say whether
`pull_request_target`, whose ref is the default branch, is one, so a run whose `sub` is
`pull_request` on any ref but a pull request's is tried only as one the edit may shut out. That run
is on a ref GitHub writes, `refs/heads/<branch>` or `refs/tags/<tag>` whose name git's
`check-ref-format` accepts and is not one `git branch`, `git tag` or `check-ref-format --branch`
refuses, nor one GitHub refuses a push of or that looks like a Git object ID (below), or
`refs/pull/<number>/merge`: GitHub's documentation of its token does
not say a token may carry no ref, so a run with none, or on any other ref, is tried only as one the
edit may shut out. That run is also one of your own: its `sub` spells the owner and the repository
each with its id or neither, its `repository_owner_id` and `repository_id` are decimal numbers
with no leading 0, the form GitHub's documentation shows its ids in, though it states no rule for
it (its [OIDC page](https://docs.github.com/en/actions/concepts/security/openid-connect)'s
example token carries `"repository_id": "74"` and `"repository_owner_id": "65"`, and its
[reference](https://docs.github.com/en/actions/reference/security/oidc) spells the immutable `sub` as
`repo:octo-org@123456/octo-repo@456789:…`), so the engine takes no other as one GitHub writes, and
they are the ids its `sub`
spells, and its owner is one you declared, with the id you declared, else one the policy names for
that name; a run of the name with another id, as of a name registered again, is tried only as one
the edit may shut out. No `Deny` that may apply to the
issuer's tokens may refuse that run: a `Deny` it does not read whole, the issuer's own or one whose
principal, as `"*"` or `NotPrincipal`, may cover the issuer, may refuse every run, so it does not
prove the edit past one. Where the grant's `sub` names no
such run, the condition would let no one in, and it says so; where `sub` already names only runs
the condition lets in, there is nothing to narrow, and it says so. It says either only where it
reads the grant whole in that form: a literal owner and repository, or the owner's `/*`, then
everything, `environment:`, `ref:` or `pull_request`, each a literal or ending in one `*`, with
its other conditions literal. Where it does not, the runs it tries are a sample, which can show
that a run gets in but never that none does, so it says it does not prove the edit. A run the
narrowed grant shuts out is said to be shut out only where the engine proves that every other
`Allow` that may apply to the issuer's tokens, the issuer's own or one whose principal, as `"*"` or
`NotPrincipal`, may cover the issuer, does not let it in: their sets do not meet, or what both let
in the narrowed grant still lets in or an exact `Deny` of the same provider refuses, or both grants, and
every `Deny` of the issuer, are read whole in that form and no run it tries gets in. A `Deny` is of
the same provider where its principal is written as the narrowed grant's is, or names a provider of
the same account and host. A `Deny` of another account's provider, of any account's, or of the bare
host may never apply to a token that comes through the grant's provider, so the engine does not
count it as refusing a run, and where the edit would rest on it, it says so. Where another grant lets one
in, it names that grant; where it does not prove that one does not, it says so; either way it does
not prove the edit. The runs it tries are every combination of the values it tries for each
claim, so a few claims of a few values each make many: it counts them before it tries one, and
where it would have to try more than 101,250, it says that is past what it tries and does not
prove the edit. Where a proof that the narrowed grant lets in no token it did not, or that another
grant does not let a run in, compares the values and patterns the grants' conditions name pair by
pair, two lists of a few dozen make thousands of pairs: it counts them before it compares one, and
where it would have to compare more than 300, it says that is past what it decides and does not
prove the edit. The engine refuses a ref not written as
`refs/heads/<branch>` or `refs/tags/<tag>`, one whose name git's `check-ref-format` rejects, as
`refs/heads/a..b` or `refs/heads/x.lock`, on which GitHub writes no run, a branch or a tag
GitHub [refuses a push of](https://docs.github.com/en/get-started/using-git/dealing-with-special-characters-in-branch-and-tag-names),
one whose name is "40 characters containing only 0-9 and A-F", as its page says, or begins with
`refs/`, and a value holding a control character or white space at either end. Where you name several populations, each narrowing is proven alone, on the
policy as it is now: make one, then ask again for the next.

It also does not prove a narrowing to a branch or a tag one of these commands refuses, though
`check-ref-format` accepts the ref: a branch whose name begins with a dash, as `refs/heads/-x`,
which git's rules for a branch name,
[`check-ref-format --branch`](https://git-scm.com/docs/git-check-ref-format), refuse;
`refs/heads/HEAD`, which `git branch` and `git checkout -b` refuse to create since git's
[2.16.0](https://github.com/git/git/blob/master/Documentation/RelNotes/2.16.0.adoc); a tag whose
name begins with a dash, as `refs/tags/-x`, for which `git tag -- -x`, run with git 2.43, printed
`fatal: '-x' is not a valid tag name.`; and `refs/tags/HEAD`, which `git tag` refuses to create
since git's [2.48.0](https://github.com/git/git/blob/master/Documentation/RelNotes/2.48.0.adoc)
(with git 2.43, `git tag HEAD` succeeds). Other commands write such refs (`git update-ref` writes
`refs/tags/-x`), a push of one may be taken, and nothing GitHub documents says it
writes no run on one, so the engine does not say the condition would let no one in: it takes no run
on one as one GitHub writes, and does not prove the narrowing, nor one that rests on such a run. The
same holds of a branch or a tag whose name is 40 hexadecimal characters with a lowercase `a`-`f`
among them: GitHub's page restricts names that look like Git object IDs, and spells them as 40
characters of 0-9 and A-F; a name with a lowercase `a`-`f` looks like one too, so the engine reads it
as one GitHub may refuse a push of, and does not say GitHub refuses it.

Where a way in lets in any repository of the owner, as `repo:acme/*` does, an environment or a ref
alone still lets in that environment or ref in every repository. Name the repository first, then
a comma:

```text
cloudarq admits role.json --owner github:acme --narrow 1=repository:acme/app,environment:prod
```

The engine adds `"token.actions.githubusercontent.com:repository": "acme/app"` beside the
environment, in the same `StringEquals` block, as one edit, and proves it as it proves one
condition, with a run of `acme/app` in GitHub's default form let in before and after it. In
`--json`, `adds.conditions` names the environment or the ref first, and the repository after it,
in the order the edit writes them. It refuses a repository named alone, one not written as
`<owner>/<repository>`, one whose runs the grant does not let in now, and a `StringEquals` block
that already names either key. A repository's name holds no comma, so the first comma ends it,
and the value after the claim is whole, commas included: `1=repository:acme/app,environment:eu,prod`
names the environment `eu,prod`. A repository is read only first; written after the claim, it is
part of the claim's value.

Three things the edit does not say:

- An environment is not a review. Anyone who can edit the repository's workflows can name the
  environment in a workflow file, and only repository admins can configure it.
- Runs started by `pull_request_target`, `workflow_run`, `schedule` and other events carry the
  default branch as their ref, so a ref pin on the default branch lets them in too. A run a pull
  request from outside the repository started can be one of them.
- Whether your pipeline's own runs still get in rests on their tokens, which the engine has not
  read: run `cloudarq admits` on the narrowed policy with `--token` to check one.

## Findings

A way in placed exactly that meets one of these rules carries a `finding` in its population, and
the text prints it under the rings, one line each: the rule, the sentence saying who the way in
lets in, and, for a role read from a bundle, the finding's id. A way in placed as `unknown` meets
no rule, and neither does one a `Deny` of the same policy refuses whole, so a population with no
`finding` is not one the engine found clean: its `state` and `basis` say how far it was read.

| Rule | The way in |
|---|---|
| `web-identity/no-owner` | Anyone who holds an account on a web-identity issuer's platform can present a token the grant admits, since nothing the grant constrains names an owner: for GitHub, no subject at all, or one such as `repo:*`, which every repository's subject matches. |
| `web-identity/owner-left-open` | As `web-identity/no-owner`, but the subject writes the start of an owner's name and leaves the rest to a wildcard, as `repo:acme*` or `repo:acm?/x` do, or several such starts, one in each pattern of a list: whoever registers a name that begins with one, `acme-evil` or `acmz`, can present a token the grant admits. |
| `aws-account/no-external-id` | A named AWS account, or a role or user in it, that nobody declared as theirs and no scan recognised as the account it read, can assume the role without sending any particular external ID: the grant asks for none, or accepts any value, as `StringLike` `"*"` does, or passes when the caller sends none, as `StringEqualsIfExists`, `StringNotEquals` and `Null` `"true"` do. |
| `aws-account/any-account` | Anyone with an AWS account can assume the role: the principal is `"*"` or `{"AWS": "*"}`, and nothing the grant constrains names an account or an organisation. |
| `github/any-repository` | Whoever runs a workflow in any repository of a GitHub owner the grant names, in the form of the subject the grant writes, can assume the role, one the policy never names included: the subject names the owner and leaves the repository to a wildcard, as `repo:acme/*` or `repo:acme/*:ref:refs/heads/main` do. GitHub's OIDC reference says repositories created after July 15, 2026 use the immutable form, `repo:OWNER@OWNER-ID/REPO@REPO-ID:…`, which `repo:acme/*` does not admit. |
| `github/any-branch` | Whoever runs a workflow on any branch of a GitHub repository the grant names, one pushed after the policy was written included, can assume the role: the subject names the repository and admits every branch of it, by one pattern or several together, as `repo:acme/app:*`, `repo:acme/app:ref:refs/heads/*`, or `repo:acme/app:ref:refs/heads/?` beside `repo:acme/app:ref:refs/heads/??*` do. |
| `github/branch-pattern` | Whoever runs a workflow on a branch of a GitHub repository the grant names, one the subject's pattern admits and the policy does not write, can assume the role, as one on `hotfix/x` can by `repo:acme/app:ref:refs/heads/hotfix/*`. |

The three `github/` rules read a way in through GitHub Actions' issuer pinned to an owner, outsider
or yours, whose term constrains `sub` and no claim but it and `aud`, and that the engine read whole.
They read the subject in the forms GitHub's
[OIDC reference](https://docs.github.com/en/actions/reference/security/oidc) gives by default,
`repo:OWNER/REPOSITORY:` followed by `environment:NAME`, `pull_request`, `ref:refs/heads/BRANCH` or
`ref:refs/tags/TAG`, and in its immutable form, with each name's id after an `@`, as
`repo:acme@123456/app@456789:ref:refs/heads/main`. A subject written for a form an owner
customised, as `repository_owner:acme`, meets none of them, and neither does a term that also
constrains another claim, as `repository_owner_id` or `actor`, which may narrow it, a policy with a
Deny of GitHub's tokens, which may refuse some of the runs, or a subject that begins a repository's
name and leaves the rest to a wildcard, as `repo:acme/app*`, which names no repository: no finding
is not a finding that the way in is narrow. A way in that meets more than one carries the widest:
`github/any-repository`, then `github/any-branch`, then `github/branch-pattern`.

A rule's id is never renamed and never given to another rule. A `finding` holds:

- `rule`, the id of the rule the way in meets.
- `id` and `pairingKey`, for a role read from a bundle; a policy read alone names no role, and
  its findings have neither. The id is the SHA-256, in lowercase hex, of the JSON array
  `["cloudarq.finding/1", rule, role, issuer, condition]` written with no whitespace: the role's
  ARN as the bundle lists it, the grant's `issuer`, and the finding's `condition` followed by its
  `unread` as one array. Each string is written as Go's `encoding/json` writes one: a quotation
  mark and a backslash escaped with a backslash; a control character as `\b`, `\f`, `\n`, `\r` or
  `\t` where it is one of those, and as `\u00` and two lowercase hex digits otherwise; `<`, `>`,
  `&`, U+2028 and U+2029 as `\u` and four lowercase hex digits (`&` is `\u0026`); and every other
  character as its UTF-8 bytes. JavaScript's `JSON.stringify`, and Python's `json.dumps` with
  `ensure_ascii=False`, write `<`, `>`, `&`, U+2028 and U+2029 as they are, so a key recomputed
  with either must escape those five first. The pairing key is the same hash without the
  condition, which pairs a finding with what it was before its condition changed. The same rule
  met by the same way into the same role keeps its id with the statements in another order, laid
  out with other whitespace or given other Sids. A Deny is part of the id only where Denies of the
  policy change whom the way in names: what each leaves of its callers is then in the finding's
  `condition`, so a Deny edited to leave others of them gives another id and the same pairing key.
  Where the Allow itself holds the way in to one account, a Deny edited to spare another beside
  it, written as its id or as an ARN with no wildcard before the end of the account, keeps the id.
  A way in that names whom its own statement names keeps the id it has without the Denies beside it.
- `callers`, who the way in lets in that the rule is about, never empty, each a `kind` and a
  `value`: `platform`, everyone with an account on the platform the grant's issuer is on, whose
  value is null; `aws-account`, one AWS account the way in names that is neither declared nor
  recognised, whose value is its ID; `github-owner`, whoever runs a workflow in any repository of
  one GitHub owner, whose value is the owner as the subject writes it, `acme` or, with its id,
  `acme@123456`; or `github-repository`, whoever runs one in one repository, whose value is it as
  the subject writes it, `acme/app` or `acme@123456/app@456789`. A `github/` rule's callers are
  each owner or repository once, in the order of the subject's members.
- `through`, what the way in comes through, as the statement writes it: the identity provider's
  ARN for a web-identity or SAML principal, or the service for a service principal. Null for an
  AWS principal, which comes through none.
- `condition`, each claim the way in's term holds, in the claims' byte order, written
  `claim=rendering`: the constraint reduced first, each run of `*` and `?` that holds a `*`
  written as its `?`s then one `*`, and a member of a list left out where another member's
  pattern holds it symbol by symbol, in a list few and short enough to compare within a fixed
  count; a longer list keeps every member. Then it is rendered as `admits` renders it: `?` for
  one not read, followed by what the parser could not read, in parentheses. So
  `repo:acme/app:*`, `repo:acme/app:**` and a list adding `repo:acme/app:ref:*` are one
  condition. Some spellings that admit the same strings stay two conditions, as
  `repo:acme/app:?*` and a list adding `repo:acme/app:*:ref:refs/heads/main`. Where
  Denies of the policy change whom the way in names, as one on `"*"` that spares one account
  does, what each Deny leaves follows the claims, one string a Deny, in byte order and each
  once: `deny unless ` and the claims it spares a caller by, written alike, with ` or ` between
  two, as `deny unless aws:principalaccount="444455556666"`. Of the values a Deny lists, those
  that name another account than the way in's, or that its callers hold none of, are left out. Two
  kinds of list are written as a SHA-256, in lowercase hex, and the Deny's own grant lists them. A
  claim with several values is written `deny unless aws:principalorgid=sha256:…`, the hash of its
  rendering, where the way in is held to an account and the values are Organizations, or the other
  way round: which is the caller's is then not known. A claim whose every value was left out is not
  written. And where
  the strings take more than 512 bytes together, one stands for them all,
  `deny unless sha256:…`, the hash of the JSON array of them, written as the id's is. Empty where
  there is neither.
- `unread`, the conditions the statement writes that the grant does not read, each written
  `operator key values`, the operator and the key in ASCII lowercase and the values as a JSON
  array, in byte order and each once. The grant writes the same list as its own `unread`. Null
  where the engine cannot tell which of the statement's principals the grant was read from,
  which says they are not known, never that there are none.
- `inputs`, facts about the way in, each written on every finding: `noSecret`, `yes` where
  anyone with an account on the platform comes in with nothing of yours to know or hold, an
  external ID among them, else `no`; `ownerLeftOpen`, the starts of an owner's name the subject
  leaves to a wildcard, as written, in byte order, each once and none beginning with another,
  and empty where it writes none; `externalId`, `required` (a value of the policy's own),
  `absent` (none, or any the caller chooses), `not-applicable` (a principal that sends none) or
  `not-known` (a constraint the engine did not read); `management`, `yes` or `no` for a role in
  an AWS Organization, as a bundle says, and `not-known` otherwise; `refs`, which git refs a token
  may come from, read for a finding of a `github/` rule: `any-branch` where a run on every branch
  of a repository it names is let in, as `repo:acme/app:*` or `repo:acme/*` lets one in,
  `branch-pattern` where one on a branch the policy does not write is, and `not-known` where
  neither is shown, which never says the refs are narrow, and `not-read` for every other rule;
  `used`, whether the way in was used, from when AWS last recorded its role used, read from a
  bundle written with `--last-use`: `no` where the role went unused in the 90 days that end four
  hours before the read, in every Region its account has enabled now, all of which AWS tracks;
  `not-known` where the role was used, since which way in was used needs the account's CloudTrail
  events, which are not read, and where no use recorded cannot say 90 days passed unused, as for
  a role made since, a bundle that holds no last-accessed job that ended, an account whose Regions
  were not read or include one AWS does not track, or,
  with no use on record within the 90 days, two facts of the bundle that cannot both be true;
  and `not-read` where the role's use was not read, and for a policy read alone; `reach`,
  `not-read`; and `registrableName` and `danglingIssuer`, `not-checked`.

## A whole AWS account

`cloudarq-collect` reads the AWS account your credentials belong to and writes one bundle,
which `cloudarq admits --bundle` answers role by role, offline:

```sh
cloudarq-collect aws --profile <yours> > estate.json
cloudarq admits --bundle estate.json
```

Each release attaches `cloudarq-collect`, and from v0.3.0 the `cloudarq` command as well, built
for macOS and Linux, on Intel and ARM, as `cloudarq-collect_<os>_<arch>` and
`cloudarq_<os>_<arch>`, and from v0.8.1 for Windows too, as
`cloudarq-collect_windows_<arch>.exe` and `cloudarq_windows_<arch>.exe`, with `SHA256SUMS`
beside the files. `SHA256SUMS` shows a download is whole, not who built it; the attestation
does that. From v0.3.0, GitHub Actions builds each file from the tagged source and attests where
it was built, and this checks that the repository's release workflow built the `cloudarq` the
one line below installs, from a release tag and not in a rehearsal from a branch, on Linux and
macOS and then on Windows:

```sh
gh attestation verify ~/.local/bin/cloudarq -R CloudArq-net/cloudarq \
  --cert-identity-regex '^https://github\.com/CloudArq-net/cloudarq/\.github/workflows/release\.yml@refs/tags/v'
```

```powershell
gh attestation verify "$env:LOCALAPPDATA\Programs\cloudarq\cloudarq.exe" -R CloudArq-net/cloudarq `
  --cert-identity-regex '^https://github\.com/CloudArq-net/cloudarq/\.github/workflows/release\.yml@refs/tags/v'
```

For a file downloaded from the release by hand, the first command below checks that the release
workflow built that exact file from the tag; the second, that it is the file attached to that
release:

```sh
gh attestation verify cloudarq_linux_amd64 -R CloudArq-net/cloudarq \
  --signer-workflow CloudArq-net/cloudarq/.github/workflows/release.yml \
  --source-ref refs/tags/v0.5.0
gh release verify-asset v0.5.0 cloudarq_linux_amd64 -R CloudArq-net/cloudarq
```

From v0.8.1, one line installs the command for the release it comes from,
checking the binary's SHA-256 against `SHA256SUMS` and installing nothing when they differ;
neither needs administrator rights:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.sh | sh
```

```powershell
powershell -c "irm https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.ps1 | iex"
```

The first, on Linux and macOS, puts `cloudarq` in `~/.local/bin` (or `CLOUDARQ_INSTALL_DIR`).
When that folder is not on `PATH`, it adds one line that puts it there to your login shell's
startup file, between the lines `# >>> cloudarq >>>` and `# <<< cloudarq <<<`, and names the
file: `~/.zshrc` for zsh; for bash, `~/.bashrc` on Linux and, on macOS, the first of
`~/.bash_profile`, `~/.bash_login` and `~/.profile` that is there, the one a login bash reads, or
a new `~/.bash_profile` when none is; `~/.config/fish/conf.d/cloudarq.fish` for fish. That block
is the only change to a file of yours, and a second run does not write it again; a block already
there for another folder is left as it is, and the line is printed. For another shell, or with
`CLOUDARQ_NO_MODIFY_PATH=1`, it changes no file and prints the line instead. When the install
makes the folder, it writes `.cloudarq-folders-made` in it, so that the uninstall can remove what
it made. The second, on Windows, puts `cloudarq.exe` in `%LOCALAPPDATA%\Programs\cloudarq` and
adds that folder to your own `PATH`, recording what it did in `.cloudarq-install` beside
`cloudarq.exe`. Run either line again to upgrade in place. To uninstall, the same script takes
off the binary and what it added to `PATH`, and nothing else:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.sh | sh -s -- --uninstall
```

```powershell
powershell -c "& ([scriptblock]::Create((irm https://github.com/CloudArq-net/cloudarq/releases/latest/download/install.ps1))) -Uninstall"
```

On Linux and macOS it takes the block off every startup file it may have written, and removes the
folders the install made once they are empty; if a startup file it must change cannot be written,
it changes nothing, the binary included, and names the file. On Windows the folder leaves `PATH`
only when the install put it there, and goes only when the install made it, each only when
`cloudarq.exe` was the last file in it.
With `CLOUDARQ_INSTALL_DIR`, put that folder in the verify line above. The release notes
give the Go version and the command that built them, so the files can be rebuilt from the tag and
compared.

From the first release whose workflow run holds the Apple signing secrets, the four macOS files
are signed with a Developer ID, with the hardened runtime, and notarised by Apple; those four are
then not the bytes a rebuild from the tag writes, and the attestation above names them as signed
by the same workflow from the same tag. A command line binary is not an app and carries no
stapled ticket, so macOS asks Apple online the first time a downloaded copy runs. The Windows
files are not signed: Windows may warn about a `cloudarq.exe` downloaded by hand, and
`SHA256SUMS` and the attestation are how to check it.

From the first release the release workflow publishes to PyPI, by trusted publishing and with
attestations naming CloudArq-net/cloudarq, `pip install cloudarq` installs the same binary, byte
for byte, as the line above: one wheel for each system and processor, holding the binary and
nothing else, and `cloudarq --version` prints the release.

`cloudarq-collect aws` only reads, with your own credentials from AWS's standard chain:
`sts:GetCallerIdentity`, `iam:ListAccountAliases`, `organizations:DescribeOrganization`,
`iam:ListRoles`, `iam:ListSAMLProviders` and `iam:GetSAMLProvider`, which is all the permission it needs.
Of each SAML sign-in provider's metadata it keeps, in `saml_providers`, the entity ID, the host people
sign in at where there is one, and a SHA-256 fingerprint of every public key in it: in `keys` those it
names for signing people in, in `other_keys` the rest, each behind the place it stands in. It never keeps
the document, which names its contact people. Metadata it cannot read whole gives no key, nor does
metadata that names two keys as the one that signs and not which, or whose entity ID holds an `@`, or a
`%40`, which stands for one, as a person's address does, and the provider carries `keys_not_read`, which says why. The findings pass these on, and no answer is read from them. The same
keys in the same places say that whoever signs people in to one account's provider can to the other's,
never who that is. With `--last-use` it also asks `iam:GetRole` of
each role, one call per role, and keeps beside the role when AWS last recorded it used, by anyone, and in
which Region, for the trailing 400 days it reports: an empty answer is no use recorded in that period,
never a role never used, and a role GetRole did not answer for, or answered with another role made since
under its name, carries `last_use_not_read` in its place, a member of the collector's own that says why.
It keeps the role's permissions boundary from the same answer, whatever became of the last use. It also runs
IAM's service last-accessed job for each role (`iam:GenerateServiceLastAccessedDetails`, then
`iam:GetServiceLastAccessedDetails` until the job completes) and keeps beside the role every service its
policies allow, with when AWS last recorded the role used with it and in which Region, for at least the last
400 days, or since AWS began to track the Region where that is less; a role whose job was refused, failed or
did not finish carries `services_not_read` in its place. A call AWS refused, or that the run's time cut, is
a line in `refused` too, and the run exits 3; after ten refusals of one in a row, or once the time is out,
it is asked no more, and each role left says so. What AWS did not refuse, as a role deleted since it was
listed or a job that failed, leaves the read whole. A job can name uses of other roles than its own. Where a
use that a job names, of whichever role, shows that the role's old last use is not its latest, that last use
can be left out, and `last_use_not_read` says why. A last use that is kept is the one `iam:GetRole` gave,
and a job may have recorded a later one. A job AWS names for two roles may be read for neither, and a use
that only it names is then not seen. Nothing of last use is a line in `limits`, since it says nothing of who
can get in: standard error counts the roles whose last use, and whose services, were not read. Where the
services are what makes the bundle larger than the 64 MB `cloudarq` reads, it is written without any role's,
each role saying so. Each keeps its permissions boundary, always, and its last use: that goes only where the
services recorded a later one, and then the role says that. A bundle still larger than that is written as a
run without `--last-use` writes it, byte for byte, with none of the last uses, boundaries, services or
reasons and no line in `refused` of their calls: one line on standard error says so, and the run exits as
that one does.

From a bundle written with `--last-use`, each role's entry in the findings says when AWS last recorded the
role used, in `use`, and which services, in `services`, each with a sentence, or, in the bundle's words,
`last_use_not_read` and `services_not_read`. A role is said unused for 90 days only where the bundle's
`regions`, what `account:ListRegions` answers, holds every Region the account has enabled and AWS lists
each as tracking a role's use for the whole 90 days
(https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html#last-accessed_tracking-period),
and the 90 days end four hours before the read, the time AWS says a use usually takes to appear. The read
is when the bundle says it began, or when AWS ended the first of its last-accessed jobs where that is
earlier, which shows a clock ahead of AWS's: every count of days before the read is from then, and each
sentence that counts says so. A clock behind AWS's is not made up for: by one up to a day behind, a role
last used up to a day before the 90 days is said used within them. Where no job of the bundle ended, only
the bundle's own time says when it was read, so no role is said unused, and a role said used within the
90 days says that this time may be wrong. The call says how a Region stands at the read, so the
sentence names each Region disabled now that AWS does not track: it may have been enabled in those days,
and a use there leaves no record. Nor may a role that was assumed and tried no service: AWS records a
role's attempts to use one (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_manage_delete.html),
and the sentence says so. Where the bundle has no `regions` or the call was refused, whether the role went
unused is not known, and the sentence says why.

Where two facts of a bundle cannot both be true, one is wrong and nothing says which, so a role is never
said unused over them. Where they are of the role itself or of the time of the read, whether it went
unused is not known, and the sentence names both: a role used, or used with a service, before it was made;
a role listed under no ID, or under the ID or the name of another; an answer the collector says it did not
read; and, which leaves the time of the read not known for every role, a role made or a use recorded more
than a day after the read, or a last-accessed job that ended more than a day from it. Where they are of
what AWS recorded, a use on record within the 90 days is a use whichever fact is wrong, so the answer is
that the role was used, and with none it is not known, and the sentence names both: a service used after
the role's last use by more than the four hours AWS says one usually takes to appear, or beside no use
recorded in the same 400 days; a use in a Region of another partition, or in one AWS did not track then; a
last-accessed job AWS answered as completed and with an error; and a list of Regions that is not the
account's whole one. A list of Regions that lacks one AWS documents or one a use is recorded in, or that
holds another partition's, is not the account's whole one, for every role; AWS documents those of `aws`,
`aws-us-gov` and `aws-cn`, and a list of any other partition's is not taken as whole.

A role said unused also carries a `removal`, unless its trust already lets no one in or IAM no longer
held the role: the policy that lets no one in, to replace its whole trust policy, proven by reading it
again, with a sentence that says, in the words of `use`, what was not read or may have left no record,
then what the change stops and how to put the trust back. What is proven is that with the change nobody
can assume the role, not that nothing needs it; or, where the engine cannot prove that policy,
`unproven` and why. It is offered, never applied, and stays apart from the fixes that narrow a way in.
The collector does not read `regions` yet: the call needs a module it does not take in this release, so
no role in a bundle it writes is said unused for 90 days, and none is offered its trust removed.
It contacts AWS alone, and whatever your AWS settings name for your credentials, such as IAM
Identity Center. `--explain` names each call on standard error before it is made, and a call AWS
refuses is written into the bundle in AWS's own words rather than dropped, but for the person who
made it: the call, the account, the role and the permission stay, and where an ARN in those words
names a user, a role's session, a federated user or an MFA device, the name reads `(removed)`. A
call that never reached AWS is written in the SDK's words, with your home directory as `~`.
`cloudarq admits --bundle` takes the same names out of a bundle an earlier collector wrote. It
exits 0 for a whole read, 3 for a partial one with the bundle still written, 1 when the account
could not be learned, and 2 for a command line it does not understand.

From your AWS Organization the bundle keeps its ID and ARN, its management account and that
account's ARN, and its feature set, and never the management account's email address. The account the bundle was read from is
recognised as yours, since your own credentials read it. So is any SAML provider of that account
that its IAM Identity Center roles trust, since only AWS can make a role on the path those roles
are on; the bundle reads nothing of the provider itself, so the answer says only that those roles
trust it, not who signs in through it. The answer says why each is yours, and keeps them apart
from what you declared. The management account and the Organization are not: a reseller or a
managed service provider may run the one, and the other may hold other companies' accounts. The
findings ask you about each instead, and say what a yes would change; `--owner` answers yes,
and `--owner not:` answers no, which leaves the owner yours by nothing else, even inside an
Organization you declared: a way in pinned to it alone is with a named outsider, exactly. A no
about the account the bundle was read from, or about a provider its Identity Center roles trust,
is refused: the scan read those as yours, and a no answers for another owner.

## A whole Entra tenant

`cloudarq-collect azure` reads the Entra tenant the Azure CLI is signed in to, with access
tokens from that sign-in, and writes one bundle, which `cloudarq admits --bundle` answers door
by door, offline:

```sh
cloudarq-collect azure --tenant <tenant ID> > tenant.json
cloudarq admits --bundle tenant.json
```

It reads the tenant's application registrations and each one's federated identity credentials
from Microsoft Graph, and the user-assigned managed identities of each subscription Azure
Resource Manager lists, with theirs, and never asks for an application's client secrets or
certificates. A call Microsoft refuses is written into the bundle with Microsoft's code and
message, but for the person who made it: an address, a guest's user principal name, and the
client and object ID Resource Manager quotes read `(removed)`. The list or door it was about
is marked `refused` or `partial`, never written as empty. What the engine would refuse a whole
bundle for is left out instead: an application or subscription whose ID is not a GUID, an
identity whose resource ID is not in the subscription that listed it, any of them listed
twice, and a credential that is not an object or names another identity. A line in `limits`
says so, and the list it was in is marked `partial`. Resource Manager lists only the
subscriptions the sign-in has been granted access to, so a list of subscriptions it answered is
marked `partial` too, with a line saying that a subscription the sign-in holds no role on, and
its managed identities, are not in the bundle. An Azure read is therefore never a whole one: it
exits 3 with the bundle written, 1 when no bundle is written, and 2 for a command line it does
not understand.

Some of what the bundle keeps is free text that people wrote, and it can name a person, or hold
an address or anything else they typed: the name and description of each federated identity
credential, from Graph and from Resource Manager, and the display names of applications,
subscriptions, vendors, their verified publishers and the resources their permissions are on, the
names of managed identities, resource groups and Azure roles, which resource IDs hold too, the
names of app roles and delegated scopes, and the name of each tenant that manages a subscription
through Azure Lighthouse. These are kept as Microsoft answered them: the person is taken out of
the words of a refusal or a limit alone. Read a bundle for such names before you hand it to
anyone.

To read a tenant signed in as an application, grant the application one Azure role and one set
of Microsoft Graph application permissions. The role, in the JSON that `az role definition
create --role-definition` takes:

```json
{
  "Name": "CloudArq collector",
  "Description": "Read-only access for cloudarq-collect azure.",
  "Actions": [
    "Microsoft.Resources/subscriptions/read",
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.ManagedIdentity/userAssignedIdentities/read",
    "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read",
    "Microsoft.Authorization/roleDefinitions/read",
    "Microsoft.Authorization/roleAssignments/read",
    "Microsoft.ManagedServices/registrationDefinitions/read",
    "Microsoft.ManagedServices/registrationAssignments/read",
    "Microsoft.Management/managementGroups/descendants/read",
    "Microsoft.ContainerService/managedClusters/read"
  ],
  "NotActions": [],
  "DataActions": [],
  "NotDataActions": [],
  "AssignableScopes": [
    "/providers/Microsoft.Management/managementGroups/{tenantId}"
  ]
}
```

`{tenantId}` is the one thing to replace: write your tenant's ID there. The scope is then your
tenant's root management group, whose ID, Microsoft says, "is the same value as the Microsoft
Entra tenant ID", and which has "all management groups and subscriptions fold up to it"; assigned
there, the role holds on every subscription: "Lower levels inherit role permissions from higher
levels." A tenant's root management group is made the first time anyone uses management groups,
and Resource Manager does not check that the one `AssignableScopes` names exists. "No one has
default access to the root management group. Microsoft Entra Global Administrators are the only
users who can elevate themselves to gain access." To keep the role off the root, write each
subscription as `/subscriptions/<subscription ID>` in `AssignableScopes` in its place, and assign
the role on each. Every action is a read, which Azure defines as a GET, so the role lets its holder
change nothing. Each reads:

| Action | What it reads |
|---|---|
| `Microsoft.Resources/subscriptions/read` | the subscriptions Resource Manager lists for the sign-in |
| `Microsoft.Resources/subscriptions/resourceGroups/read` | each subscription's resource groups, at each of which the registration assignments are listed, unless the subscription holds no registration definition |
| `Microsoft.ManagedIdentity/userAssignedIdentities/read` | each subscription's user-assigned managed identities |
| `Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read` | each user-assigned managed identity's federated identity credentials |
| `Microsoft.Authorization/roleDefinitions/read` | the name of each role an Azure Lighthouse registration definition gives |
| `Microsoft.Authorization/roleAssignments/read` | role assignments, which say who holds an Azure role at a scope; no call of the collector reads them |
| `Microsoft.ManagedServices/registrationDefinitions/read` | each subscription's Azure Lighthouse registration definitions |
| `Microsoft.ManagedServices/registrationAssignments/read` | the Azure Lighthouse registration assignments at each subscription and at each of its resource groups, unless the subscription holds no registration definition |
| `Microsoft.Management/managementGroups/descendants/read` | the management groups and subscriptions beneath a management group; no call of the collector reads them |
| `Microsoft.ContainerService/managedClusters/read` | AKS clusters, each with the OIDC issuer a federated identity credential can name; no call of the collector reads them |

The Microsoft Graph application permissions are `Application.Read.All`, `Policy.Read.All`,
`Policy.Read.PermissionGrant`, `CrossTenantInformation.ReadBasic.All`, `AgentIdentity.Read.All`
and `AgentIdentityBlueprint.Read.All`, and, for a vendor's delegated permission grants,
`Directory.Read.All` or `DelegatedPermissionGrant.Read.All`: which of the two is not decided yet.
Microsoft's pages for listing a service principal's delegated permission grants and for listing
every grant in a tenant name `Directory.Read.All` as the least privileged permission, and neither
names `DelegatedPermissionGrant.Read.All`, a narrower one; whether it reads those grants is being
checked. Of the set, the collector's calls need `Application.Read.All`, `AgentIdentity.Read.All`,
`AgentIdentityBlueprint.Read.All` and the permission for delegated grants; no call needs
`Policy.Read.All`, `Policy.Read.PermissionGrant` or `CrossTenantInformation.ReadBasic.All`. A test
holds the role, the permissions and the collector's calls to one another: it runs the collector
against a stand-in for Microsoft that answers every list, and every call the collector makes needs
an action the role holds or a permission of the set, and every action of the role is needed by a
call or named, in the test, with the read it is held for.

It also reads which applications are agentIdentityBlueprint objects, and which agentIdentity
objects each one created: Graph's list of agentIdentityBlueprint objects, its list of agentIdentity
objects, and the `@odata.type` Graph writes on an application, each item kept by its IDs alone. An
application any of the three names as a blueprint is one, and its credentials are read at the path
Microsoft documents for a blueprint's; one is known not to be a blueprint only where the list of
blueprints was read whole and none of the three names it. Graph's pages give
`AgentIdentityBlueprint.Read.All` and `AgentIdentity.Read.All` as the least privileged permissions
for those reads; where Graph refuses one, the bundle says so, and the list is never taken for an
empty one. A blueprint is answered as an application is, from the same credentials, in a
blueprint's words, and its door, of the kind `agent-identity-blueprint`, says what else its
credentials open: every agentIdentity it created, which holds no credential of its own, listed by
ID only where Graph's list of them was read whole; those it may have created in other tenants,
where it is not single-tenant, which no read of this tenant reaches; and each one's agentUser
account, which is not read. An application whose being a blueprint was not read, as where the list
of them was refused, says so in a line of its own, and is answered as before. Why either list was
not read whole is the tenant's, so the service principals' lines say it once, and each door that
needs the list refers to them.

It also reads the tenant's service principals, every page of Graph's list of them, never
filtered. A principal of an application registered in this tenant or in Microsoft's services
tenant, and every principal of the types `ManagedIdentity`, `Legacy`, `ServiceIdentity` and
`SocialIdp`, is counted and not kept. Every other is a vendor's: the principal of an application
another organisation registered, or of one whose tenant Graph does not give or whose type the
collector does not know. A vendor's is kept with its name, its tenant, its verified publisher,
and what it was granted here: its app role assignments, the application permissions it uses with
no user signed in, and its delegated permission grants, those for every user and those made for
one user each, which are counted by resource and scope and never name the user. Each resource it
holds a permission on is read once, so that an application permission is named by its app role's
value. A vendor's credentials are on the application object in the tenant that registered it,
which no read of this tenant reaches. Graph's pages give `Directory.Read.All` as the least
privileged permission for listing a principal's delegated grants, and `Application.Read.All` for
the other reads.

Each vendor's principal is a door of its own, of the kind `vendor-application`. Its way in is the
credentials on its application object, which its answer places as one grant: with the tenant its
application is registered in, a named outsider, where Graph says the principal is of the type
`Application` and names that tenant, since that tenant decides who holds them, and who does is never
readable from yours; and with anyone, not known, where Graph gives no tenant or another type. The
tenant cannot be declared as yours, no fix is proven, and no bound is named, since Conditional
Access for workload identities does not cover multitenant applications. Above its answer, its door
says what it can do here: its application permissions, used with no user present, by their app
roles' values, grouped by the resource each is on, or by ID where the resource was not read; the
delegated scopes it holds for every user who signs in to it; those granted user by user, with how
many users each set was granted for, and that who made each grant is not read; where it is another
tenant's agentIdentityBlueprint, every agentIdentity it created here; and what is not read: its
Azure role assignments, its directory roles, its groups, and the credentials its service principal
holds in this tenant. A list Graph refused or answered in part is said to be, in the words of the
refusal or the limit, and never as holding nothing. After every door, the findings and the text say
whether the vendors are known whole, and how many principals of Microsoft's services tenant and of
every other kind Graph listed; a bundle without the list, as an older collector writes, says the
vendors were not read, never that there are none.

It also reads each subscription's Azure Lighthouse delegations, through which principals of another
tenant hold Azure roles on the subscription or on its resource groups and which the subscription's
own role assignments never show: the registration definitions listed at the subscription, the
registration assignments listed at the subscription and at each of its resource groups, since no
page says whether the list at a subscription holds its resource groups', and the name of each role
a definition gives. Microsoft says a registration definition is created "in each subscription that
contains a delegated resource group", so in a subscription whose list of definitions was read whole
and holds none, and whose own list of assignments answered none, the assignments at its resource
groups are not asked for, and those groups are counted as not asked. A resource group whose
assignments were read whole is counted too, and only one whose list was refused or partial is
written by its ID with that list's status. A definition's principals are users, groups or service
principals of the managing tenant, and nothing read says which, so each is kept as a number, 1 to k
within its definition, never by its object ID or name; an eligible authorization keeps the
multi-factor provider and the longest activation recorded on it and how many approvers it names.
Each list has its own status, and `managedByTenants` from ARM's list of subscriptions is kept as a
cross-check, never as the list of delegations. The Azure role above holds the action each of these
reads needs. `cloudarq admits --bundle` counts these members in no answer: where a subscription's
lists hold a delegation, were not read whole or are absent, or Resource Manager names a managing
tenant no definition names, it says so in one sentence beside the subscription, and that an `exact`
is of who can sign in as one identity, never of who holds an Azure role there.

Each application and managed identity is answered as `--dialect azure` answers its
credentials, under its name and ID, but for its fixes: deleting a credential is proven only on
a door whose credentials were all read whole, since a document handed to `--dialect azure` alone
is not known to hold every credential of its door. A door whose credentials Microsoft refused,
answered in part, or answered at Resource Manager's `api-version` 2024-11-30, which shows no
flexible credential's `claimsMatchingExpression`, is answered as not known, in words naming the
refusal, the limit or the version, with anyone at all unknown in its rings, whether or not it
held a credential; a door read whole with no credential is one nobody signs in as through one,
and writes no rings. Nothing in a tenant is recognised as yours; `--owner` declares owners, as for
an AWS account.

## A Google Cloud project

`cloudarq-collect gcp` reads one Google Cloud project, with an access token from the Google
Cloud CLI's sign-in, and writes one bundle:

```sh
cloudarq-collect gcp --project <project ID or number> > project.json
cloudarq admits --bundle project.json
```

It only reads. From Resource Manager it reads the project's number and parent, the folders above
it up to the organisation, and the allow policy of the project, of each folder and of the
organisation. From IAM it reads the project's workload identity pools and their providers,
soft-deleted ones included, listing pools at the global location alone, since IAM refused a list
at a regional location and one at a wildcard location with 400 `INVALID_ARGUMENT`; its service
accounts and the allow policy of each; and the permissions of every role those policies grant to
a member that can be a workload identity pool's principal, to anyone (`allUsers`,
`allAuthenticatedUsers` or `principalSet://goog/public:all`), or to a Kubernetes service account
written `serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]`, the members the engine weighs
by the permissions of their role. From Cloud Asset it reads the
policies set on the project's own resources that name a workload identity pool, where Cloud
Asset's API is enabled in the project: the search names the project as its quota project, so
where the API is not enabled Google refuses it and the bundle says so, while asked without one,
Google answered such a search as one that found nothing. The search needs Cloud Asset Viewer and
Service Usage Consumer on the project. Its calls are GETs, and
`getIamPolicy`, which Google defines as a POST and which changes nothing; every policy is asked
for at version 3, so that a binding's condition is read with it. The token comes from
`gcloud auth print-access-token`, and no other gcloud command is run: the collector never asks
who is signed in, and nothing gcloud prints reaches the bundle or the terminal.

Inside policies, the members that name people are written `(removed)`. A Google account or group,
deleted or not, and a workforce identity pool's principal keep their kind and lose their value, in
their place, as `user:(removed)`, and the bundle's `people` counts them, policy by policy. A member
that can be a workload identity pool's principal, in any spelling the engine could read as one, a
service account, a domain, a trust domain's principal, and sets such as `allUsers` are kept as
Google wrote them; any other member is written `(removed)` whole. So a pool principal's subject,
group or attribute value is kept, and where the identity provider's tokens carry a person's address
there, the bundle holds it. An audit config, whose exempted members are people, a condition's title
and description, and a service account's description are not kept, and a provider's display name
and description and a SAML provider's metadata, which the engine never reads, are written
`(removed)` in their place, and an X.509 provider's certificates, which it does not read either, are
taken out. A service account's display name is kept, free text that can name a person: the engine
names the door by it. A call Google refuses is written with its HTTP status,
Google's status name, and the reason, service and permission its error names, never its message,
and the list or policy it was about is marked `refused` or `partial`, never written as empty.
Google answers the list of a deleted pool's providers 404, so their refusal adds a `why`: Google
lists no providers under a deleted pool. `cloudarq admits` says that why after Google's words, on
standard error and in the answer that rests on the refused list.

A read of a project is never a whole one. Cloud Asset's search is the only read of the policies
set on the project's own resources, and Google says that not all asset types are searchable; so
where Cloud Asset answers, a line in `limits` says that a pool's principal bound directly on a
resource may be missing, and that the collector's query was observed to find a pool's
`principal://` and `principalSet://` members alike, and one whose subject holds a percent escape.
Google returns only the bindings a query matches, and the query names workload identity pools
alone, so the line says too that a binding on a resource to `allUsers`, `allAuthenticatedUsers`,
`principalSet://goog/public:all` or a Kubernetes service account written
`serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]` is not looked for, and that anyone,
or such an account, may hold a role there that the bundle does not show. It answers only where
its API is enabled, which a collector that only reads cannot do, and where it does not, the line
says instead that the policies set on the project's resources themselves are not all in the
bundle, and that a pool's principal, or anyone, bound directly on a resource may hold a role it
does not show. So the collector exits 3 with the bundle written, 1 when no bundle is
written, and 2 for a command line it does not understand. `--explain` says why, and what a read
with nothing refused needs, in the words of Google's pages, and names each call before it is
made.

`cloudarq admits --bundle` answers each door of the project, of two kinds. The first is a service
account: who can act as it through workload identity federation. Its bindings are those of its own
allow policy and of the project's, each folder's and the organisation's, since a role granted on a
container applies to everything in it. A binding opens the account by what its role lets a member
do, never by the role's name: a role whose permissions hold `iam.serviceAccounts.getAccessToken`,
`getOpenIdToken`, `signJwt`, `signBlob` or `implicitDelegation`, which act as the account, or
`iam.serviceAccountKeys.create` or `storage.hmacKeys.create`, which make a key of the account's
own, or the `setIamPolicy` permission of the account, the project, a folder or the organisation, with which a member can grant
itself one of these, opens it, a custom or basic role included. A role whose permissions were not
read, or whose name Google wrote with `_withcond_` because a version 1 read hid its condition, is
read as opening it, with a note saying so, and so is a role that holds `iam.serviceAccounts.actAs`
and none of these: Google says attaching the account to a resource takes that and the permissions
to create the resource, which the bundle does not read. A role that lets a member change who can
act as the account (a pool or a provider created, updated or restored, a managed identity updated, a
workforce pool provider created, a custom role updated or restored, an API key bound to it, the
project or a folder moved, a deployment made or its policy set) and holds none of these may open it,
and the door is then not read whole. Who can run code on a resource the account is attached to,
which acts as it, is not read, and a door nobody enters says so. A call the bundle names as refused
or cut short is not read whole, even where its list or policy says `read`. A binding whose role is named `_withcond_`
is read as holding unconditionally, with a note saying its condition was not read, on every door
and wherever a member of it is met with a provider. A binding whose condition the engine reads but
does not evaluate is read so too, with a note on the grant of every member of it, one met with a
provider or not. A grant that rests on such a role or condition, or on a role whose permissions
were not read, and a grant whose member binds the provider only on a reading Google's pages do not
settle (a project spelt by ID, a percent escape, another case, a selector of no form Google
documents for the pool), is never placed as exact: the binding may not let the member in, so the
rings say it could get in, and so does the headline a proven fix gives for after it.

The second is a resource whose own allow policy binds a workload identity pool's principal, or
`allUsers`, `allAuthenticatedUsers` or `principalSet://goog/public:all`: who can hold a role on it
through workload identity federation with no service account between, as Google recommends,
naming service account impersonation the alternative. The project, each folder and the
organisation are such doors where their own policies bind one, or where Google refused their own
policies, which may bind one and are answered as not known; and so is each resource Cloud
Asset's search found such a policy on. Every role opens a resource's door, and each grant names
its role. A resource takes the bindings of the containers it is in beside its own, and the door
of the project, a folder or the organisation says that the role holds on everything in it. A
search result for the project, a folder, the organisation or a service account is no second door:
its bindings are read beside that resource's policy, a binding the two write alike once. A
resource Cloud Asset's search alone found is never read whole, since Google says its results
"will only contain the bindings that match your query"; the findings say so once, and each such
door says so in its headline.

Each member that is a workload identity pool's principal is met with every provider of its pool,
soft-deleted and disabled ones included, as `--dialect gcp` reads each provider; a member of a pool
the bundle does not hold, another project's, or of one whose providers were not read whole, is read
as admitting everything. Google names a provider by its project's number, in its default audience
and in the pool a member names, so where Resource Manager answered for the project, a provider
whose name spells the project by its ID is placed by the number it read, with a note saying so;
where it did not, the provider is read as its own document says, its default audience
unconstrained. A member that spells its pool's project by ID, under a provider whose name spells it
by number, or by the same ID, whether the number places the provider or not, is read as binding the
provider, and its note gives Google's rule as the doubt: "You must use the project number, not the
project ID, in the member identifier". A member written
`serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]`, which Google's page on Workload
Identity Federation for GKE binds so that a Kubernetes ServiceAccount can act as the account, is a
principal of that project's GKE pool, `PROJECT_ID.svc.id.goog`, and, the bundle holding no such
pool, is read as admitting everything. A member on `attribute.aws_role` of a provider of AWS that
maps nothing of its own, so that Google's default mapping applies, or that writes exactly that
mapping, admits the ARNs the mapping gives the member's value, read by Google's definition of
`extract`: every session of the role, for an assumed role's ARN, and that ARN alone, for one that
holds no `assumed-role`. The note on its grant says the default is the mapping applied and how the
value was read. Any other value, any other mapping by an expression, and an `attributeCondition` on
such an attribute are read as not evaluated, with the doubt stated. `allUsers`,
`allAuthenticatedUsers` and `principalSet://goog/public:all` are placed with anyone. Google says
`allAuthenticatedUsers`, anyone with a Google account, "Does not include identities that come from
external identity providers (IdPs) through identity federation", so the answer says that anyone
with a Google account gets in outside workload identity federation, never through it. Every other
member of a binding that opens the door, or may, a person, a group, another service account, a
domain, gets in outside workload identity federation, and is counted by kind on a line of its own
and never placed in a ring; a service account and a domain are named by value, since neither names
a person, at most 512 of them in one door's answer, which counts the rest and says it leaves them
unnamed. One whose binding is conditioned may, and a deleted one has no access. A member of a kind
the engine does not read, or that the bundle writes `(removed)`, may be a workload's, so it is
counted nowhere, and the door is not read whole, and says so. One that can stand for a service account, another service
account, a group, a domain, the owners, editors or viewers of a project, or Resource Manager's set
of a container's service accounts, may be one a workload federated into a pool acts as through a
door of its own; the engine does not follow who can act as it, so the door is not read whole, and
says so. Every member the engine prints is written first through the collector's own strip, so a
Google account, a group or a workforce pool's principal is never printed by its value, in a bundle
written by hand either; a pool principal's subject, group or attribute value, which the strip
keeps, is printed, and can hold a person's address. A door whose own policy, the project, what
stands above it, a policy of these, a role of a binding that names a pool's principal or anyone,
the list of pools, or a named pool's providers was not read whole is answered as not known, in
words naming what was not read and why, and is never one nobody gets in through. Every service
account takes the members bound above it, each met with every provider of its pool, so a bundle's
answers grow as its accounts by those members by those providers; the engine answers a door in at
most 512 grants, and a bundle's doors, in the order its findings write them, in at most 32 MB of
answers. A door past either bound, and every door after the one that would take the answers past 32
MB, is not answered: its answer's error says which bound and why, the command names it on standard
error and exits 1, and it is never one nobody gets in through.

The one fix the engine proves for Google Cloud is removing a member from its binding, and only on
a door read whole. The engine answers the door again without the member, every other member bound
again from its binding's and its provider's bytes and placed with the same owners, and offers the
removal only when the member lets in no population but this one's owners, no member left lets
them in by name, and every grant left lands where it did. The fix names the member, the binding's
role and the allow policy the change is made in, and, for the project's, a folder's or the
organisation's policy, how many of the bundle's doors the same change touches; it carries no
`edit`, since the change is made in Google Cloud. A fix of a role that can make a key or write a
binding says that those stay. The headline after it is what the door read again without the member
says, and says so where a resource is then no door; and the engine models no token's life, so the fix ends on what the change
leaves working. On a service account's door, as for an Entra credential, that is "Tokens and sessions issued before the change keep working until they expire." On a
resource's door, IAM checks the allow policy each time a principal tries to access the resource,
so the fix says that once the change has propagated, which Google says takes "typically 2
minutes, potentially 7 minutes or longer", a federated token issued before it no longer holds the
role through the member, and that a token minted with the role before then, such as a service
account's access token, keeps working until it expires. Removing a member that Cloud Asset's
search alone shows is not proven, nor is any change on a door not read whole. Tightening a provider's
`attributeCondition` is named in words, and disabling or soft-deleting a provider is never a fix:
Google says of a disabled provider that "existing tokens still grant access". A project with no
service account says so in place of their answers. Nothing in a project is recognised as yours;
`--owner` declares owners, as for an AWS account.

## What it reads, and what it does not

- **It reads AWS IAM role trust policies**, the document in a role's `AssumeRolePolicyDocument`;
  with `--dialect azure`, the federated identity credentials of one Microsoft Entra
  application or user-assigned managed identity; and, with `--dialect gcp`, the providers of
  one Google Cloud workload identity pool. No other document is read by the command: an allow
  policy handed to `--dialect gcp` is refused, since it names who is bound to a role and not
  who a provider admits.
- **Of a pool's providers, it answers who can obtain a federated token, not what the token
  reaches.** A federated token reaches only what allow policies grant the pool's principals, by
  service account impersonation or on resources directly, less what deny policies and Principal
  Access Boundary policies keep from them, and a document of providers holds none of these
  policies; the answer says so, and names the pool's state as not read, since a disabled or
  deleted pool exchanges no token. Providers of more than one pool are refused,
  and a provider that names no pool is not placed in one. A provider that sets `jwksJson` or
  `discoveryUri` verifies tokens against keys that are not the ones its issuer publishes, so its
  issuer is not read and who holds the keys is not known. No fix in such an answer is proven:
  the document is not known to hold every provider of the pool, and the fix it names, an
  `attributeCondition` that no longer admits the population, is named in words. Disabling or
  soft-deleting a provider is no revocation: of a disabled provider, Google says "existing tokens
  still grant access", and a soft-deleted one can be restored for about thirty days.
- **It reads nothing else about your account.** Beyond the roles, `cloudarq-collect aws` reads
  the account's alias and which AWS Organization it is in. Service control policies, resource
  control policies and the account's identity providers can narrow who gets in; the answer names
  them as not read rather than assuming them away. Of an Entra tenant, `cloudarq-collect azure`
  reads each application's IDs, name, sign-in audience and the type Graph writes on it, the IDs of
  each agentIdentityBlueprint and of each agentIdentity with its blueprint's appId, never their
  names, each service principal's IDs, name, type, tenant and verified publisher, keeping a
  vendor's alone, each vendor's app role assignments by their IDs and its delegated grants by
  consent type, resource and scope, never the user one was made for, each resource principal's
  IDs, name and app roles' IDs and values, each subscription's ID, name, tenant, state and the
  tenants ARM says manage it, each managed identity's IDs and name, and each Azure Lighthouse
  registration definition's ID, its managing tenant's ID and name and its authorizations' roles, with each
  principal and approver by a number or a count, never its object ID or name, each registration
  assignment's ID, scope and definition, each resource group's ID and each role's name;
  agentUser objects are not read; the Conditional Access policies for
  workload identities can refuse an application's token requests, and the answer names them as
  not read. Of a Google Cloud project, deny policies and Principal Access Boundary policies are
  never read: either can keep a workload identity pool's principals from a service account or a
  resource, and every door's answer with rings names both as not read. A pool's state is read and
  never taken as narrowing who gets in, since it is a setting its owner can change; the answer
  names it where a pool a member names is not active, or its state was not read.
- **It looks nothing up.** Who holds a GitHub organisation name today, or whether an identity
  provider exists in the account, is not computed.
- **It does not rank.** There is no score or severity; the answer is the set of identities, in
  words and as JSON.
- **What it knows about each issuer is data**: which claims name a tenant, the forms a subject
  takes, which condition keys AWS documents for the issuer. That data comes from the census
  module, [`github.com/CloudArq-net/issuers`](https://github.com/CloudArq-net/issuers). An
  issuer the census does not describe gets the widest reading: its conditions are not
  evaluated, and its grant is placed with *anyone*, as unknown.
- **Conditions are evaluated only on the keys AWS documents for an issuer**, as the census
  records them. In census v0.2.0 those issuers are GitHub Actions
  (`token.actions.githubusercontent.com`), Bitbucket Pipelines, Spacelift, CircleCI (its
  `oidc.circleci.com/project-id` key alone), Amazon EKS, Azure Kubernetes Service and Google
  Kubernetes Engine cluster issuers, AWS outbound identity federation, Google
  (`accounts.google.com`), Amazon Cognito identity pools, Login with Amazon, Facebook and
  Microsoft Entra ID. For every other issuer, GitLab.com, HCP Terraform, Buildkite and GitHub's
  per-enterprise issuer path included, each condition is reported `not evaluated`, the set is
  an upper bound, and the grant's ring rests on what the census records of the issuer alone. A
  GitLab.com policy pinned to one project and branch is therefore placed with *anyone*, as
  unknown: the census does not record that GitLab.com's tokens need an account, and the
  conditions that name the project are not read.

In a Microsoft Entra credential, an expression's clauses are evaluated only on the claims and
operators Microsoft documents for the issuer, which it does for GitHub Actions, GitLab and HCP
Terraform; any other clause is reported `not evaluated`, and so is the subject of a credential
read where its expression is not shown.

The repository also holds a reader for the JSON of `terraform show -json`. It is tested against
the corpus under `testdata/`; the command does not use it.

## Building and testing

```sh
git clone https://github.com/CloudArq-net/cloudarq
cd cloudarq
make check
```

`make check` builds, vets and tests every package, then runs five stricter checks, and prints
`all checks green` only if all of them pass. The last, `make size`, needs TinyGo 0.42.0, Binaryen's
`wasm-opt` and `brotli`; without them, `make check-go` runs every other check:

- `make purity`: no pure package imports `net`, `os`, `os/exec`, `syscall`, `bufio`,
  `database/sql`, a source of randomness (`math/rand`, `math/rand/v2`, `crypto/rand`,
  `hash/maphash`) or a cloud SDK, directly or through another package. The one way through is
  `encoding/json`, `fmt`, `crypto/sha256` and `time`, which reach `os` but do IO only on a file
  or connection they are handed.
- `make licence`: LICENSE is FSL-1.1-ALv2's text, and no file of the repository names the
  Apache License 2.0 as the engine's own: no package manifest, and none of the engine's own
  words but the sentences `test/arch/licence_test.go` lists. Third-party notices and licence
  texts keep their own licences.
- `make determinism`: the tests that hold the output byte-identical for identical input run in
  twenty fresh processes, and every run must pass.
- `make cover`: fails if any statement of `internal/eval`, `internal/trust`, `internal/parse`
  or `internal/ring` is not run by their tests. It says only that the code ran; what the code
  must do is held by the corpus under `testdata/`, the property tests, and the conformance
  suite that reads each case in every cloud's syntax.
- `make size`: the WebAssembly engine, built as it ships, takes no more than 410,000 bytes
  compressed with brotli.

CI runs every one of them but `make size`. [docs/OVERVIEW.md](docs/OVERVIEW.md) describes how the engine is
layered and where each part lives.

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md). Please do not open a public issue for a vulnerability.

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

From v0.4.0, CloudArq is source available under the Functional Source License, Version 1.1,
with the Apache License 2.0 as its future licence (FSL-1.1-ALv2); see [LICENSE](LICENSE). You
may use, change and share it for any purpose but a competing use, as LICENSE defines one, and
each version becomes available under the Apache License 2.0 on the second anniversary of the
day it was made available. Versions v0.1.0 to v0.3.0 stay under the Apache License 2.0 they
were released with. [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) list the
third-party material the repository contains, each under its own licence.

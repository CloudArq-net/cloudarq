# Callers on Azure — the case table

`azure-cases.json` holds refusal messages as Microsoft Graph and Azure Resource Manager word them, and
some forged, each with the exact text a strip must turn it into: the same message without the people
it names. The call, the scope, the subscription and the permission stay. The file is plain JSON and
nothing in it depends on Go, so an implementation of the grammar below in any language can be held to
it, case for case. Its members are those of `cases.json`, the table for AWS: `id`, `shape`, `message`,
`want` and `source`, where `source` is the Microsoft page the shape comes from, or `synthetic`.

Every name, address and ID in it is made up: `contoso.com` and `fabrikam.onmicrosoft.com` are the
example domains Microsoft's pages use [GUEST], and every GUID is visibly fake
(`aaaaaaaa-0000-4000-8000-000000000001`, `11111111-1111-4111-8111-111111111111`). Microsoft's pages
were read on 2026-10-09.

## Why a second grammar

AWS names the caller of a refused call in an ARN, which the AWS grammar reads. Microsoft names people
otherwise: by user principal name or email address, which a guest's holds twice, and, in Azure
Resource Manager's refusals, as "The client '<identifier>' with object id '<identifier>' does not have
authorization to perform action … over scope …" [ARM]. Neither form holds `arn:`, so the AWS grammar
leaves both as they are. The collector removes its own caller's exact names, as the access token gives
them, before this grammar runs; this grammar is what the engine applies again to every bundle it
reads, so it alone must leave no address and no quoted caller behind.

## The grammar every `want` follows

1. **Addresses.** The message is read as runs: a run is the longest stretch of bytes holding no
   separator. The separators are every byte from U+0000 to U+0020 (the space and the control
   characters), U+007F, and `"` `(` `)` `,` `;` `<` `>` `[` `]` `{` `}`. A run that holds `@`, `%40`,
   or `#EXT#` in any case is replaced whole by `(removed)`.
   - `@` is the address itself, in a user principal name and in an email address alike.
   - `%40` is `@` percent-encoded, as it stands in a URL's path.
   - `#EXT#` is what a guest's user principal name holds: "the email of the guest user, followed by
     #EXT#, followed by the tenantname.onmicrosoft.com", as `john_contoso.com#EXT#@fabrikam.onmicrosoft.com`
     [GUEST]. A run holding `#EXT#` without the `@` after it is still a guest's name.
   - The apostrophe is inside runs, not a separator. An address ARM quotes, `'jane@contoso.com'`, goes
     with its quotes, and an address holding an apostrophe, `o'brien@contoso.com`, is one run: were
     the apostrophe a separator, its `o` would be left behind.
   - Every byte of a character beyond ASCII is inside runs, so an address in a script beyond ASCII is
     one run, and U+00A0 does not end one: what follows it up to the next separator goes with the
     address.
2. **Quoted names.** After every `client '` and every `object id '`, in any case, the bytes up to the
   next apostrophe, or to the end of the message when none follows, become `(removed)`. The phrase
   itself and both apostrophes stay. The name ARM writes there can be a user principal name, which
   rule 1 has already removed, an application's ID for a service principal, or anything else, so
   everything up to the apostrophe goes, whatever it holds.
   - The phrase needs nothing before it: `subclient '` holds `client '`.
   - Every byte is read for a phrase, those inside a name included. A phrase standing inside an
     earlier name ends with the apostrophe that closes that name, so the names never overlap, and
     both go.

Rule 1 runs before rule 2. Anything else is left exactly as it was: Microsoft's codes and messages
without a person, scopes, subscription IDs, action names, and Go's words for a call that failed.

**Twice is once.** `(removed)` holds no apostrophe, neither phrase, and none of rule 1's marks, and it
begins and ends with a separator. So after one strip no run holds a mark, every phrase left is
followed by `(removed)` and its apostrophe or the end, and nothing can be made across the token: a
second strip finds nothing new and writes the same text. Every `want` stripped again is itself.

Removing too much is the safer error: a run holding `@` that names no one goes, and so does a quoted
name after `client '` that is an application's ID.

## The shapes

- **`no-person`** (6). Nothing changes, byte for byte. Graph's documented refusal `Access to OData is
  disabled.` [GRAPH-AUTH] and the example error message `Uploaded fragment overlaps with existing
  data.` [GRAPH]. ARM's `NoRegisteredProviderFound` message in its documented form, "No registered
  resource provider found for location {location} and API version {api-version} for type
  {resource-type}" [ARM], filled in with the preview API version the collector asks first. ARM's
  throttling message in the form [ARM-COMMON] gives, with a subscription ID and an apostrophe-quoted
  operation that stay. Two synthetic: the word `client` without an apostrophe after it, and a tab,
  CR LF and characters beyond ASCII of two, three and four bytes in UTF-8.
- **`arm-client`** (8). ARM's AuthorizationFailed form [ARM], `The client '<identifier>' with object
  id '<identifier>' does not have authorization to perform action '…' over scope '…'`, filled in with:
  a user principal name (rule 1 takes it with its quotes, rule 2 the object ID); an application's ID,
  as for a service principal (rule 2 takes both); a guest's user principal name [GUEST]; an address
  holding an apostrophe; a display name with a space (synthetic: ARM's page shows `<identifier>`, and
  a name that is no address must go too); the whole sentence in upper case; a name never closed, which
  runs to the end; and `object id '…'` alone.
- **`address`** (11), synthetic. An address in prose; at a sentence's end, whose full stop goes with
  it; in angle brackets after a display name, which stays (the grammar reads addresses, not prose; the
  collector's own pass takes its caller's display name out); three in a list set off by a comma and a
  semicolon; inside a URL in Go's words, and percent-encoded there; one beyond ASCII; one alone; in
  parentheses, in double quotes, in braces and brackets.
- **`guest`** (3). A guest's user principal name in prose [GUEST]; its `#EXT#` part without the `@`;
  and `#ext#` in lower case.
- **`unanswered`** (2), synthetic. Go's words for a request whose host could not be looked up, which
  hold a Graph URL and stay; and the collector's own sentence for an answer that was not Microsoft's
  error JSON, which holds an apostrophe and stays.
- **`forged`** (14), all synthetic: text Microsoft does not send, which a strip must still handle
  exactly.
  - `at-sign-alone`, `percent-40-not-an-address`, `ext-alone`: a mark alone is an address to the
    grammar, and goes.
  - `already-removed`, `token-in-prose`: a message already holding the token is unchanged.
  - `phrase-inside-a-name`: `The client 'object id 'x' y'`. The first name runs to the apostrophe
    that ends the second phrase; the second name, `x`, goes too, and ` y'` stays.
  - `two-clients`, `empty-name` (an empty name becomes the token all the same), `phrase-at-the-end`
    (a phrase with nothing after it), `phrase-glued-to-a-word`.
  - `nul-ends-a-run`: U+0000 is a separator, so `jane` before it stays and the address after it
    goes; Microsoft writes no address holding U+0000.
  - `tab-ends-a-run`, `del-ends-a-run`: what follows the separator stays.
  - `no-break-space-inside-a-run`: U+00A0 is inside the run, so the word after it goes with the
    address.

## Not covered here

This table tests the grammar alone. It does not cover the collector's pass that removes the exact
names its access token gives (`oid`, `upn`, `unique_name`, `preferred_username`, `email`, `name`,
`given_name`, `family_name`) wherever they stand: that pass belongs with the collector's own tests,
not this table. A person named in prose, by a display name that is not after `client '` and not the
caller's, is not read by the grammar.

## Sources

- [ARM] https://learn.microsoft.com/en-us/azure/azure-resource-manager/troubleshooting/error-register-resource-provider
- [ARM-COMMON] https://learn.microsoft.com/en-us/azure/azure-resource-manager/troubleshooting/common-deployment-errors
- [GRAPH] https://learn.microsoft.com/en-us/graph/errors
- [GRAPH-AUTH] https://learn.microsoft.com/en-us/graph/resolve-auth-errors
- [GUEST] https://learn.microsoft.com/en-us/entra/external-id/user-properties

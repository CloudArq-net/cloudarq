// The differential: the engine compiled to WebAssembly must render every
// document byte for byte as the native engine does, for admits and for
// explain, over the policies of the corpus and over the shapes a pasted
// document can take that no fixture has: nesting at and past the entry's bound, a member the grammar
// does not define, a document past the engine's bound, a token nested too
// deep; and so must the findings of bundles, every answer re-marked
// with other owners, and the whole fixed policy of each principal. Then the entry's refusal of depth with the engine answering after
// it; the engine's own time on a 50-statement policy in node, which is the
// engine's number and not that of any page embedding it; where the heap
// stands over repeated calls on that
// policy and on the largest document the engine reads; the glue's
// replacement of an instance past its memory bound; and the glue's
// recovery from a trap, proven on a build that still traps.
//
// The heap's levels are printed as one run's sample and asserted as bounds,
// never as equalities: where TinyGo's collector doubles moves between runs on
// the same build, so a gate written as "the level at call 100 equals the
// level at call 200" fails at random on a correct engine.
//
//   node web/engine/diff.mjs <engine.wasm> <native helper binary> <work dir> [<trapping.wasm>]
//
// Exits non-zero on the first difference; a difference is a blocker, not a
// tolerance. Nothing here evaluates: both sides are the same Go, and the
// comparison is bytes.
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";

const [wasmPath, nativeBin, work, trappingPath] = process.argv.slice(2);
if (!wasmPath || !nativeBin || !work) {
  console.error("usage: node web/engine/diff.mjs <engine.wasm> <native helper> <work dir> [<trapping.wasm>]");
  process.exit(2);
}

// The loader under test is engine.ts beside this file: it returns an engine
// object and writes nothing to globalThis, so the glue this differential
// exercises is the loader's own.
const { loadEngine } = await import("./engine.ts");
const engineModule = await WebAssembly.compile(readFileSync(wasmPath));
const engine = await loadEngine(engineModule);
for (const name of ["admits", "explain", "findings", "remark", "fixed"]) {
  if (typeof engine[name] !== "function") {
    console.error(`the loader did not return ${name}`);
    process.exit(1);
  }
}
if (globalThis.admits !== undefined || globalThis.explain !== undefined) {
  console.error("the loader wrote the engine onto globalThis; it is handed to the caller, not left where anything can reach it");
  process.exit(1);
}
const { admits, explain } = engine;

const native = (...args) => execFileSync(nativeBin, args, { maxBuffer: 64 << 20 });

const corpus = [
  ...readdirSync("testdata/policies").filter(f => f.endsWith(".json")).sort().map(f => join("testdata/policies", f)),
  ...readdirSync("testdata/grants").sort().map(d => join("testdata/grants", d, "aws.json")),
];
// What a person pastes that is not a bare trust policy: the output of the
// AWS CLI around one, a policy URL-encoded, and documents that are no trust
// policy at all, each of which the engine unwraps or names before any
// policy is read, in every format the directory holds.
const given = readdirSync("testdata/given").sort().map(f => join("testdata/given", f));

// policyOf is a policy of n statements, each its own repository, so the
// answer has n grants
function policyOf(n) {
  const statements = [];
  for (let i = 0; i < n; i++) {
    statements.push({
      Sid: `Repository${i}`,
      Effect: "Allow",
      Principal: { Federated: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
      Action: "sts:AssumeRoleWithWebIdentity",
      Condition: {
        StringEquals: {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:repository_id": String(100000 + i),
        },
        StringLike: { "token.actions.githubusercontent.com:sub": `repo:acme/service-${i}:*` },
      },
    });
  }
  return JSON.stringify({ Version: "2012-10-17", Statement: statements }, null, 2);
}

// The engine's bounds, as the report package states them; the shapes below
// sit on either side of each. deepObjects(n) nests n + 1 objects, and so
// does deepPolicy(n), beside the Statement member a document writes to be
// read as a policy rather than named as no policy at all.
const maxDocumentBytes = 256 << 10;
const maxTokenBytes = 16 << 10;
const maxDocumentNesting = 1000;
const maxTokenNesting = 500;
const deepObjects = n => "{" + '"a":{'.repeat(n) + "}".repeat(n + 1);
const deepPolicy = n => '{"Statement":[],"a":' + deepObjects(n - 1) + "}";
const padded = (n, head, tail) => head + "a".repeat(n - head.length - tail.length) + tail;
const shapes = {
  "objects-125-deep.json": deepObjects(125),
  "objects-200-deep.json": deepObjects(200),
  "objects-999-deep.json": deepObjects(maxDocumentNesting - 1),
  "objects-1000-deep.json": deepObjects(maxDocumentNesting),
  "objects-1001-deep.json": deepObjects(maxDocumentNesting + 1),
  "policy-200-deep.json": deepPolicy(200),
  "policy-999-deep.json": deepPolicy(maxDocumentNesting - 1),
  "arrays-3000-deep.json": '{"Statement":' + "[".repeat(3000) + "]".repeat(3000) + "}",
  "condition-value-900-deep.json": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":' + "[".repeat(900) + "]".repeat(900) + "}}}]}",
  "misspelt-member.json": '{"Version":"2012-10-17","Statement":[],"Statment":{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}}',
  "scalar-statement.json": '{"Version": 2012, "Id": 5, "Statement": "nope"}',
  "member-beyond-ascii.json": '{"Version":"2012-10-17","Statement":[{"Sid":"Caf\\u00e9 \\ud83d\\ude00","Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","St\\u00e4tement\\u2603":1}],"\\u00dcnknown\\ud83d\\ude00":{"x":"y"}}',
  "at-the-bound.json": padded(maxDocumentBytes, '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}],"Id":"', '"}'),
  "past-the-bound.json": padded(maxDocumentBytes + 1, '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}],"Id":"', '"}'),
  "not-json.txt": "{ this is not a policy",
  "fifty-statements.json": policyOf(50),
};
for (const [name, text] of Object.entries(shapes)) writeFileSync(join(work, name), text);
const fifty = shapes["fifty-statements.json"];
const documents = [...corpus, ...given, ...Object.keys(shapes).map(name => join(work, name))];

// Tokens every document is explained against: one no corpus grant admits on
// every claim, so that explain's rejection paths are compared as well as its
// admitted ones; a whole token; and shapes at and past the reader's bounds.
const segment = text => Buffer.from(text).toString("base64url");
const deepToken = n => '{"a":' + "[".repeat(n) + "]".repeat(n) + "}";
const tokens = {
  "foreign-token.json": JSON.stringify({ iss: "https://token.actions.githubusercontent.com", aud: "https://github.com/acme", sub: "repo:acme-evil/infra:ref:refs/heads/main", repository_id: "1" }, null, 2),
  "whole-token.txt": "eyJhbGciOiJSUzI1NiJ9." + segment('{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main","repository_owner_id":"123456","repository_id":"456789"}') + ".c2ln",
  "token-499-deep.json": deepToken(maxTokenNesting - 1),
  "token-500-deep.json": deepToken(maxTokenNesting),
  "token-9990-deep.json": deepToken(9990),
  "token-at-the-bound.json": padded(maxTokenBytes, '{"sub":"', '"}'),
  "token-past-the-bound.json": padded(maxTokenBytes + 1, '{"sub":"', '"}'),
  "token-not-json.txt": "not a token",
};
for (const [name, text] of Object.entries(tokens)) writeFileSync(join(work, name), text);

let differences = 0;
let explains = 0;
function compare(label, fromWasm, fromNative) {
  if (Buffer.from(fromWasm, "utf8").equals(fromNative)) return;
  differences++;
  console.error(`DIFFERENT: ${label}`);
  console.error(`  wasm:   ${fromWasm.slice(0, 400)}`);
  console.error(`  native: ${fromNative.toString("utf8").slice(0, 400)}`);
}

for (const file of documents) {
  const text = readFileSync(file, "utf8");
  const fromWasm = admits(text);
  compare(`admits ${file}`, fromWasm, native("admits", file));

  const against = Object.keys(tokens).map(name => [name, join(work, name)]);
  for (const grant of JSON.parse(fromWasm).grants ?? []) {
    if (!grant.witness) continue;
    const path = join(work, `witness-${grant.number}.json`);
    writeFileSync(path, grant.witness);
    against.push([`witness of grant ${grant.number}`, path]);
  }
  for (const [label, path] of against) {
    explains++;
    compare(`explain ${file} with ${label}`, explain(text, readFileSync(path, "utf8")), native("explain", file, path));
  }
}
// Findings: one bundle holding every document above as a role's trust
// policy, as cloudarq-collect writes one, answered with no owner and with
// owners declared; the same documents on the path AWS gives the roles it
// makes for a service, where the engine reads each trust to say whether the
// role is AWS's; every case of the bundle corpus; then bundles the engine
// refuses. The engine's name is the one build.sh stamped into the module.
const engineName = `cloudarq ${process.env.CLOUDARQ_ENGINE_VERSION ?? "0.0.0-dev"}`;
const collected = (documentsAsRoles, edit = b => b) => JSON.stringify(edit({
  format: "cloudarq.collect/v1", provider: "aws", account: "123456789012", partition: "aws", alias: "production",
  collected_at: "2026-10-02T18:00:00Z", collector: "cloudarq-collect 0.2.0",
  pages: [{ Roles: documentsAsRoles.map((file, i) => ({
    Path: "/", RoleName: `role-${i}`, RoleId: `AROA${i}`, Arn: `arn:aws:iam::123456789012:role/role-${i}`,
    CreateDate: "2024-01-02T03:04:05Z", AssumeRolePolicyDocument: readFileSync(file, "utf8"),
  })), IsTruncated: false }],
  refused: [{ call: "iam:ListAccountAliases", code: "AccessDenied", message: "not authorized" }], limits: [],
}), null, 2);
const bundles = {
  "bundle-of-every-document.json": collected(documents),
  "bundle-of-the-corpus.json": collected(corpus),
  "bundle-of-no-role.json": collected([]),
  "bundle-of-a-newer-format.json": collected(corpus.slice(0, 1), b => ({ ...b, format: "cloudarq.collect/v2" })),
  "bundle-of-a-stranger.json": collected(corpus.slice(0, 1), b => ({ ...b, account: "999999999999" })),
  "bundle-not-json.txt": "PK not a bundle",
  "bundle-on-aws-path.json": collected(documents, b => ({ ...b, pages: b.pages.map(page => ({ ...page, Roles: page.Roles.map(role => ({
    ...role, Path: "/aws-service-role/organizations.amazonaws.com/",
    Arn: role.Arn.replace(":role/", ":role/aws-service-role/organizations.amazonaws.com/"),
  })) })) })),
};
// Bundle depth: the corpus's first role with a member nesting arrays so
// the whole bundle is n levels deep, at the bound and far past both it and
// where the engine trapped before it (about 1,325 levels), so native and
// the engine give the same refusal rather than a trap.
const maxBundleNesting = 500;
const deepBundle = n => '{"deep":' + "[".repeat(n - 1) + "]".repeat(n - 1) + "," + collected(corpus.slice(0, 1)).slice(1);
bundles["bundle-500-deep.json"] = deepBundle(maxBundleNesting);
bundles["bundle-2000-deep.json"] = deepBundle(2000);
for (const name of readdirSync("testdata/bundles").sort()) {
  bundles[`corpus-${name}.json`] = readFileSync(join("testdata/bundles", name, "bundle.json"), "utf8");
}
const ownerLists = { "no-owner.txt": "", "owners.txt": "github:acme\naws:111122223333\nnot an owner" };
for (const [name, text] of Object.entries({ ...bundles, ...ownerLists })) writeFileSync(join(work, name), text);
let findingsCalls = 0;
for (const bundle of Object.keys(bundles)) {
  for (const owners of Object.keys(ownerLists)) {
    findingsCalls++;
    const fromWasm = engine.findings(readFileSync(join(work, bundle)), ownerLists[owners]);
    compare(`findings ${bundle} with ${owners}`, fromWasm, native("findings", join(work, bundle), join(work, owners), engineName));
  }
}
{
  const deep = JSON.parse(engine.findings(readFileSync(join(work, "bundle-2000-deep.json")), ""));
  const sentence = `the bundle is nested 2000 levels deep; the engine reads up to ${maxBundleNesting} levels, and level ${maxBundleNesting + 1} opens at byte ${8 + maxBundleNesting - 1}`;
  if (deep.error !== sentence || deep.roles) {
    console.error(`FAIL: the bundle nested 2000 deep was not refused as expected: ${JSON.stringify(deep).slice(0, 300)}`);
    process.exit(1);
  }
  const atTheBound = JSON.parse(engine.findings(readFileSync(join(work, "bundle-500-deep.json")), ""));
  if (atTheBound.error || atTheBound.roles?.length !== 1) {
    console.error(`FAIL: the bundle nested ${maxBundleNesting} deep, the bound itself, was not read: ${JSON.stringify(atTheBound).slice(0, 300)}`);
    process.exit(1);
  }
}
// A differential in which no role was said to be AWS's compared that
// reading on nothing, so the roles explained are counted and must be some.
const explained = Object.keys(bundles)
  .map(bundle => JSON.parse(engine.findings(readFileSync(join(work, bundle)), "")).roles ?? [])
  .reduce((n, roles) => n + roles.filter(role => role.managed !== null).length, 0);
if (explained === 0) {
  console.error("FAIL: no role of any bundle was said to be AWS's, so that reading was never compared");
  process.exit(1);
}
// The same for the account a scan read, recognised as the reader's, and for
// the Organization's questions: a differential in which no owner was
// recognised, or no role said what a yes would move, compared neither.
const corpusRoles = Object.keys(bundles).filter(bundle => bundle.startsWith("corpus-"))
  .flatMap(bundle => JSON.parse(engine.findings(readFileSync(join(work, bundle)), "")).roles ?? []);
const recognisedRoles = corpusRoles
  .filter(role => (role.answer.grants ?? []).some(g => (g.populations ?? []).some(p => p.owners.some(o => o.recognised)))).length;
const movable = corpusRoles.filter(role => role.would_move.length > 0).length;
if (recognisedRoles === 0 || movable === 0) {
  console.error(`FAIL: ${recognisedRoles} roles of the bundle corpus recognised an owner and ${movable} said what a yes would move, so one of them was never compared`);
  process.exit(1);
}
const everyRole = JSON.parse(engine.findings(readFileSync(join(work, "bundle-of-every-document.json")), ""));
if (everyRole.roles?.length !== documents.length || everyRole.engine !== engineName) {
  console.error(`FAIL: the bundle of every document gave ${everyRole.roles?.length} roles for ${documents.length} documents, engine ${everyRole.engine}`);
  process.exit(1);
}
// Remark: each document's answer kept as admits writes it, and as the
// findings keep it with each owner list in the form a caller that parsed
// them passes back, and each answer of the bundle corpus, which recognise
// the account their scan read, re-marked with each owner list and with one
// past its bound; then an answer another build wrote, and text that is no
// answer. A differential that compared only declines would compare
// nothing, so the outcomes are counted and each must occur.
const remarkOwners = { ...ownerLists, "owners-past-the-bound.txt": "github:o\n".repeat(65) };
writeFileSync(join(work, "owners-past-the-bound.txt"), remarkOwners["owners-past-the-bound.txt"]);
const kept = documents.map(file => admits(readFileSync(file, "utf8")));
kept.push(...corpusRoles.map(role => JSON.stringify(role.answer)));
for (const owners of Object.values(remarkOwners)) {
  const keptWith = JSON.parse(engine.findings(readFileSync(join(work, "bundle-of-every-document.json")), owners));
  kept.push(...keptWith.roles.map(role => JSON.stringify(role.answer)));
}
const remarkCases = [];
for (const answer of kept) {
  for (const owners of Object.keys(remarkOwners)) remarkCases.push([answer, owners, engineName]);
}
remarkCases.push([kept[0], "owners.txt", "cloudarq 0.0.0-another-build"], ["{ not an answer", "owners.txt", engineName]);
const remarked = { redrawn: 0, engine: 0, owners: 0, answer: 0 };
const keptPath = join(work, "kept-answer.json");
for (const [answer, owners, wrote] of remarkCases) {
  const fromWasm = engine.remark(answer, remarkOwners[owners], wrote);
  writeFileSync(keptPath, answer);
  compare(`remark of a kept answer with ${owners}, written by ${wrote}`, fromWasm, native("remark", keptPath, join(work, owners), wrote, engineName));
  const outcome = JSON.parse(fromWasm).declined ?? "redrawn";
  remarked[outcome] = (remarked[outcome] ?? 0) + 1;
}
// Fixed: the whole fixed policy of each role of the bundles that hold the
// corpus, for each principal its answer's ways name, at the offsets of the
// principal's literal where the role's document first writes it, and at
// the offsets a proven fix names, one byte in as well; and a role the
// bundle does not have. A differential that compared only refusals, or
// only policies, compared one of them on nothing, so both are counted.
const fixedOutcomes = { policy: 0, error: 0 };
let fixedCalls = 0;
for (const bundle of ["bundle-of-every-document.json", ...Object.keys(bundles).filter(name => name.startsWith("corpus-"))]) {
  const bytes = readFileSync(join(work, bundle));
  const roles = JSON.parse(bytes.toString("utf8")).pages.flatMap(page => page.Roles);
  for (const owners of Object.keys(ownerLists)) {
    const found = JSON.parse(engine.findings(bytes, ownerLists[owners]));
    // a bundle the engine refuses has no role to ask for; asked all the
    // same, it says why
    for (const role of found.roles ?? [{ arn: roles[0]?.Arn ?? "arn:aws:iam::123456789012:role/none", answer: {} }]) {
      const document = roles.find(r => r.Arn === role.arn)?.AssumeRolePolicyDocument ?? "";
      const spans = [];
      for (const population of (role.answer.grants ?? []).flatMap(g => g.populations ?? [])) {
        for (const leaf of population.way?.principal ?? []) {
          const at = document.indexOf(JSON.stringify(leaf.text));
          if (at >= 0) spans.push([at, at + JSON.stringify(leaf.text).length]);
        }
        const edit = population.way?.fix?.edit;
        if (edit) spans.push([edit.leaf.start, edit.leaf.end], [edit.leaf.start + 1, edit.leaf.end]);
      }
      spans.push([0, 0]);
      for (const [arn, [start, end]] of [...spans.map(span => [role.arn, span]), [`${role.arn}-not-in-the-bundle`, spans[0]]]) {
        fixedCalls++;
        const fromWasm = engine.fixed(bytes, ownerLists[owners], arn, start, end);
        compare(`fixed ${bundle}, ${arn} at ${start}-${end}, with ${owners}`, fromWasm, native("fixed", join(work, bundle), join(work, owners), arn, String(start), String(end)));
        fixedOutcomes[JSON.parse(fromWasm).policy === undefined ? "error" : "policy"]++;
      }
    }
  }
}
const said = outcome => (outcome === "redrawn" ? "redrawn" : `declined ${outcome}`);
console.log(`differential: ${documents.length} documents (${corpus.length} of the corpus, ${Object.keys(shapes).length} generated) through admits, ${explains} explain calls, ${findingsCalls} findings calls over ${Object.keys(bundles).length} bundles (${explained} roles said to be AWS's, ${recognisedRoles} of the corpus recognising the account read, ${movable} saying what a yes would move), ${remarkCases.length} remark calls over ${kept.length} kept answers (${Object.entries(remarked).map(([outcome, n]) => `${n} ${said(outcome)}`).join(", ")}), ${fixedCalls} fixed calls (${fixedOutcomes.policy} giving a policy, ${fixedOutcomes.error} giving why not), ${differences} differences`);
const unseen = Object.keys(remarked).filter(outcome => remarked[outcome] === 0);
if (unseen.length > 0) {
  console.error(`FAIL: no remark call was ${unseen.map(said).join(" or ")}, so that outcome was never compared`);
  process.exit(1);
}
if (fixedOutcomes.policy === 0 || fixedOutcomes.error === 0) {
  console.error(`FAIL: ${fixedOutcomes.policy} fixed calls gave a policy and ${fixedOutcomes.error} gave why not, so one of them was never compared`);
  process.exit(1);
}
if (documents.length === 0 || differences > 0) process.exit(1);

// Depth. A document nested 200 deep trapped the engine on the toolchain's
// 64 KB stack, and the trap was permanent; the engine's build answers it,
// refuses one past the bound in a sentence that names the depth and the
// bound, and answers the document after either as it would have anyway.
{
  const answered = JSON.parse(admits(deepPolicy(200)));
  if (answered.error || answered.grants.length !== 1) {
    console.error(`FAIL: the document nested 201 deep was not answered: ${JSON.stringify(answered).slice(0, 200)}`);
    process.exit(1);
  }
  const refused = JSON.parse(admits(deepObjects(maxDocumentNesting)));
  const sentence = `the document is nested ${maxDocumentNesting + 1} levels deep; the engine reads up to ${maxDocumentNesting} levels, and level ${maxDocumentNesting + 1} opens at byte ${5 * maxDocumentNesting}`;
  if (refused.error !== sentence || refused.document || refused.grants.length !== 0) {
    console.error(`FAIL: the document nested ${maxDocumentNesting + 1} deep was not refused as expected: ${JSON.stringify(refused).slice(0, 300)}`);
    process.exit(1);
  }
  const good = "testdata/grants/03-whole-organisation/aws.json";
  const after = admits(readFileSync(good, "utf8"));
  if (!Buffer.from(after, "utf8").equals(native("admits", good)) || JSON.parse(after).grants.length !== 1) {
    console.error("FAIL: the document after the refusal was not answered as native answers it");
    process.exit(1);
  }
  console.log(`depth: 201 levels answered (${answered.grants.length} grant), ${maxDocumentNesting + 1} levels refused ("${refused.error}"), the next document answered as native does; engine replaced ${engine.replacements()} times`);
}

// The engine's own time, in node, on the 50-statement policy: the engine's
// number, which any caller's time includes.
const grants = JSON.parse(admits(fifty)).grants.length;
if (grants !== 50) {
  console.error(`expected 50 grants from the 50-statement policy, got ${grants}`);
  process.exit(1);
}
for (let i = 0; i < 20; i++) admits(fifty); // warm the module before timing it
const samples = [];
for (let i = 0; i < 50; i++) {
  const t0 = performance.now();
  admits(fifty);
  samples.push(performance.now() - t0);
}
samples.sort((a, b) => a - b);
const median = samples[Math.floor(samples.length / 2)];
console.log(`engine timing: admits() on 50 statements (${grants} grants, ${fifty.length} bytes) in node: median ${median.toFixed(2)} ms, min ${samples[0].toFixed(2)} ms, max ${samples[samples.length - 1].toFixed(2)} ms over ${samples.length} runs`);

// The answer's buffer. TinyGo grows a slice to the next power of two, so the
// 50-statement policy's answer, past 128 KiB, sits in a 256 KiB block. The
// engine writes each answer into the block the one before it used, which the
// loader has decoded by then: a fresh block on every call, with the smaller
// ones it grew through, is what pushed the collector into a further doubling
// of linear memory. Two answers that fit in one block start at one address.
// The instance is started as the loader starts it, because the loader keeps
// the answer's address to itself.
{
  const { goRuntime } = await import("./go.ts");
  const Go = await goRuntime();
  const go = new Go();
  const instance = new WebAssembly.Instance(engineModule, go.importObject);
  void go.run(instance);
  const { memory, reserve, answerAt } = instance.exports;
  const policy = new TextEncoder().encode(fifty);
  const answeredAt = [];
  for (let call = 0; call < 2; call++) {
    // reserve first and read the buffer after it, as the loader does: a
    // reserve that grows memory detaches the buffer read before it
    const at = reserve(policy.length) >>> 0;
    new Uint8Array(memory.buffer, at, policy.length).set(policy);
    instance.exports.admits(policy.length);
    answeredAt.push(answerAt() >>> 0);
  }
  if (answeredAt[0] !== answeredAt[1]) {
    console.error(`FAIL: two answers to the 50-statement policy were written at ${answeredAt[0]} and ${answeredAt[1]}; the second fits in the block the first used`);
    process.exit(1);
  }
  console.log(`answer buffer: two answers to the 50-statement policy written at one address, ${answeredAt[0]}`);
}

// The heap. Linear memory never shrinks and the collector doubles it rather
// than compact, so a document re-read on every edit must settle. Where
// a run's doublings land is not deterministic: on the same build the
// largest document has reached its level at call 5 in one run and call 84
// in the next, and an earlier version of this gate asserted that the level
// at call 100 equalled the level at call 200, which is a statement about
// when rather than about what and failed at random on a correct build.
//
// What is asserted here holds on every run, and each assertion says what it
// rests on.
//
//   · The 50-statement policy, which stands for a document re-read on
//     every edit, costs no instance replacement over 400 calls, and —
//     because nothing was replaced, so the level is that one instance's —
//     settles at or under the level recorded below. An engine that needed
//     more would read higher or cost a replacement, and either fails. A
//     caller that re-reads a document on every edit depends on it: a
//     replacement starts a fresh instance, whose heap grows again.
//   · The largest document the engine reads settles at or under the level
//     recorded below, measured with the ceiling lifted. Past the ceiling
//     the glue replaces the instance, and memoryBytes() then reads the
//     fresh one: a hungrier engine reads *lower*, not higher, so a level
//     taken under the default bound is an under-approximation of what the
//     engine asked for. Measured without a ceiling there is nothing to
//     replace and the number is the engine's own.
//   · Nothing exceeds one doubling of the bound. This one holds by
//     construction of the glue rather than by the engine's behaviour — the
//     instance is replaced past the bound and the collector grows by
//     doubling — and it is here so that a glue that stopped replacing is
//     caught. What proves the replacement happens at all is the small-bound
//     block further down, which is deterministic.
//
// Every measurement runs on a fresh instance. Four of them on one instance
// measures the sequence rather than the document, and that is how the
// earlier gate came to report a level of 144 MB followed by one of 72.
const largest = policyOf(Math.floor(maxDocumentBytes / (policyOf(50).length / 50)) - 2);
if (largest.length > maxDocumentBytes) {
  console.error(`the largest generated document is ${largest.length} bytes, past the bound of ${maxDocumentBytes}`);
  process.exit(1);
}
const mb = n => `${(n / 1048576).toFixed(0)} MB`;
const memoryBound = 1 << 28;
// Past anything either document has reached, so the instance measured under
// it is never replaced and its level is the engine's own. Written as a power
// and not as a shift: 1 << 31 is negative in JavaScript, which made every
// call exceed the bound and replaced the instance 400 times — the check that
// the unbounded run replaced nothing is what said so.
const noCeiling = 2 ** 31;
// Ceilings and not equalities, because a run that settles lower is a run
// that cost less. Measured 2026-12-26, on an engine that starts at 255 pages,
// 15.9 MB: the 50-statement policy at 15.9 MB on forty of forty fresh
// instances, after its 200 admits and after its 200 explain calls; the
// largest document, with the ceiling lifted, at 31.9 MB on fourteen of
// twenty-four and 63.8 MB on ten. The collector grows by doubling, so one
// doubling is the unit of the spread, the ceiling is the higher of the two,
// and a regression is caught when it costs a further doubling. A ceiling set
// at the lower of the two fails by chance on a correct build, which is the
// nondeterminism this gate was rewritten to remove. The 50-statement policy's
// second ceiling is the exception: it stands one doubling above the only
// level that policy was seen at, so one further doubling in explain passes it
// and two do not.
// admits is the call made on every edit, and it is the half of the 400 calls
// whose level is held to no doubling at all. It carries its own ceiling so
// that the wider one below cannot hide a doubling in the call made most
// often.
const readerAdmitsBytes = 16 * 1048576;
const readerSettledBytes = 32 * 1048576;
const largestSettledBytes = 64 * 1048576;

// heap runs each phase 200 times on one fresh instance and prints where the
// heap stood after the first call, the hundredth and the two hundredth.
// Those levels, the peak and the replacement count are one run's sample and
// are printed as such: on one build the largest document settled at 31.9 MB
// in some runs and 63.8 MB in others. What the gate asserts is underneath
// them and holds on every run.
async function heap(label, phasesOf, bound = memoryBound) {
  const instance = await loadEngine(engineModule, { memoryBound: bound });
  const phases = phasesOf(instance);
  const after = {};
  const readings = phases.map(([name, call]) => {
    const at = {};
    for (let i = 1; i <= 200; i++) {
      call();
      if (i === 1 || i === 100 || i === 200) at[i] = instance.memoryBytes();
    }
    after[name] = at[200];
    return `${name} ${mb(at[1])} after 1, ${mb(at[100])} after 100, ${mb(at[200])} after 200`;
  });
  console.log(`memory, this run's sample: ${label}, on a fresh instance: ${readings.join("; ")}; peak ${mb(instance.peakMemoryBytes())}, engine replaced ${instance.replacements()} ${instance.replacements() === 1 ? "time" : "times"}`);
  return { after, settled: instance.memoryBytes(), peak: instance.peakMemoryBytes(), replaced: instance.replacements() };
}

const grantsOfLargest = JSON.parse(admits(largest)).grants.length;
const reader = await heap(`the 50-statement policy (${fifty.length} bytes), 200 admits then 200 explain`, engine => [
  ["admits", () => engine.admits(fifty)],
  ["explain", () => engine.explain(fifty, tokens["foreign-token.json"])],
]);
if (reader.replaced > 0) {
  console.error(`FAIL: the 50-statement policy cost ${reader.replaced} instance replacement(s) over 400 calls; each one starts a fresh instance whose heap grows again`);
  process.exit(1);
}
if (reader.after.admits > readerAdmitsBytes) {
  console.error(`FAIL: the 50-statement policy stood at ${mb(reader.after.admits)} after 200 admits, past the ${mb(readerAdmitsBytes)} recorded for it`);
  process.exit(1);
}
if (reader.settled > readerSettledBytes) {
  console.error(`FAIL: the 50-statement policy settled at ${mb(reader.settled)} on one instance, past the ${mb(readerSettledBytes)} recorded for it`);
  process.exit(1);
}
console.log(`memory: the 50-statement policy cost no replacement over 400 calls, stood at ${mb(reader.after.admits)} after its 200 admits and settled at ${mb(reader.settled)}, at or under the ${mb(readerAdmitsBytes)} and ${mb(readerSettledBytes)} recorded for them; nothing was replaced, so those levels are one instance's own`);
const biggest = await heap(`the largest document (${largest.length} bytes, ${grantsOfLargest} grants), 200 admits then 200 explain`, engine => [
  ["admits", () => engine.admits(largest)],
  ["explain", () => engine.explain(largest, tokens["foreign-token.json"])],
]);
// the same document again with the ceiling lifted: nothing is replaced, so
// what memoryBytes() reads is what the engine asked for rather than what
// the instance after it starts at
const unbounded = await heap(`the largest document again, with the ${mb(memoryBound)} ceiling lifted`, engine => [
  ["admits", () => engine.admits(largest)],
  ["explain", () => engine.explain(largest, tokens["foreign-token.json"])],
], noCeiling);
if (unbounded.replaced > 0) {
  console.error(`FAIL: the instance measured without a ceiling was replaced ${unbounded.replaced} time(s), so its level is not one instance's; raise noCeiling past ${mb(unbounded.peak)}`);
  process.exit(1);
}
if (unbounded.settled > largestSettledBytes) {
  console.error(`FAIL: the largest document settled at ${mb(unbounded.settled)} with the ceiling lifted, past the ${mb(largestSettledBytes)} recorded for it`);
  process.exit(1);
}
console.log(`memory: the largest document settled at ${mb(unbounded.settled)} with the ceiling lifted, at or under the ${mb(largestSettledBytes)} recorded for it`);


// The replacement path, proven on a bound the largest document crosses on
// every run: the instance is replaced past it, and the call after answers
// as native does. Neither document reaches the default bound, so this block
// alone proves the replacement. The bound is above where the engine starts
// and under its first doubling, so a new instance stands under it and one
// that was counted as replaced and kept stands past it.
{
  const crossed = 1 << 24;
  const small = await loadEngine(engineModule, { memoryBound: crossed });
  let calls = 0;
  while (small.replacements() === 0 && calls < 50) {
    small.explain(largest, tokens["foreign-token.json"]);
    calls++;
  }
  const after = small.admits(readFileSync("testdata/grants/03-whole-organisation/aws.json", "utf8"));
  const same = Buffer.from(after, "utf8").equals(native("admits", "testdata/grants/03-whole-organisation/aws.json"));
  console.log(`replacement: on a ${mb(crossed)} bound the engine was replaced after ${calls} explain ${calls === 1 ? "call" : "calls"} on the largest document (peak ${mb(small.peakMemoryBytes())}, now ${mb(small.memoryBytes())}); the call after ${same ? "answered as native does" : "DID NOT answer as native does"}`);
  if (small.replacements() === 0 || small.memoryBytes() > crossed) {
    console.error(`FAIL: on a ${mb(crossed)} bound the engine counted ${small.replacements()} replacement(s) over ${calls} explain calls on the largest document and stands at ${mb(small.memoryBytes())}, so the ceiling the loader holds memory to is not enforced`);
    process.exit(1);
  }
  if (!same) {
    console.error("FAIL: the call after a replacement did not answer as native does, so a replaced engine answers differently from the one it replaced");
    process.exit(1);
  }
}

// The ceiling that follows from it, read off the two runs under the default
// bound, which neither document reaches today. It holds by construction, as
// the instance is replaced past the bound and the collector grows by
// doubling: what it catches is an engine that passes one doubling of the
// bound on either document.
for (const [label, measured] of [["the 50-statement policy", reader], ["the largest document", biggest]]) {
  if (measured.peak > 2 * memoryBound) {
    console.error(`FAIL: ${label} reached ${mb(measured.peak)}, past one doubling of the ${mb(memoryBound)} bound`);
    process.exit(1);
  }
}
console.log(`memory: under the ${mb(memoryBound)} bound neither document exceeded one doubling of it, the ceiling the replacement above enforces`);

// Recovery. No document is known to trap the engine's build, so the glue's
// path through a trap is proven on a build of the same engine linked with
// the toolchain's 64 KB stack, which a document nested 125 levels deep,
// inside the entry's bound, overflows: the call throws, and the next call
// meets a live engine whose answer is the native one.
if (trappingPath) {
  const trapping = await loadEngine(await WebAssembly.compile(readFileSync(trappingPath)));
  const deep = deepObjects(125);
  const good = readFileSync("testdata/grants/03-whole-organisation/aws.json", "utf8");
  let trapped = null;
  try {
    trapping.admits(deep);
  } catch (err) {
    trapped = err;
  }
  if (!trapped) {
    console.error("FAIL: the trapping build did not trap on the document nested 125 levels deep; the recovery path went unexercised");
    process.exit(1);
  }
  const after = [trapping.admits(good), trapping.explain(good, tokens["foreign-token.json"])];
  const expected = [native("admits", "testdata/grants/03-whole-organisation/aws.json"), native("explain", "testdata/grants/03-whole-organisation/aws.json", join(work, "foreign-token.json"))];
  const recovered = after.every((text, i) => Buffer.from(text, "utf8").equals(expected[i]));
  console.log(`recovery: the 64 KB-stack build trapped (${trapped.constructor.name}: ${trapped.message}); the next admits and explain ${recovered ? "answered as native does" : "DID NOT answer as native does"}`);
  if (!recovered) process.exit(1);
}

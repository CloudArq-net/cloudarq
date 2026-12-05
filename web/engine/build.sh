#!/usr/bin/env bash
# Builds the engine as a WebAssembly module and checks the build.
#
# In order: vet, the registry's tests built by TinyGo for wasip1 and run under
# Node's WASI, the TinyGo build and wasm-opt, the module's size against its
# budget, that it links the census's tenancy data and not the census whole,
# the loader's own tests, the differential that holds every answer to the
# native engine's byte for byte, the entry's refusal of depth, where the heap
# settles, the loader's replacement of an instance past its memory bound and
# after a trap, and what -opt=s would cost. Every step prints what it
# measured; a step that cannot run fails the build rather than printing a
# pass.
#
# It needs Go, TinyGo 0.42.0, Binaryen's wasm-opt, brotli and a Node that runs
# TypeScript by stripping its types. It was last run with Go 1.27.1, TinyGo
# 0.42.0, wasm-opt version 132, brotli 1.2.0 and Node 22.21.0.
#
#   WORK=<dir> web/engine/build.sh    writes the module and the intermediate
#                                     files under <dir>; without WORK they go
#                                     to a new temporary directory
set -euo pipefail
cd "$(dirname "$0")/../.."

# The most bytes the module may take compressed with brotli -q 11, as the
# size step below measures it. Raising it again needs measured options
# first: what each way of keeping the module within it saves and costs.
budget_brotli=410000
work=${WORK:-$(mktemp -d)}
mkdir -p "$work"

echo "── vet ──"
go vet ./web/...
GOOS=js GOARCH=wasm go vet ./web/wasm
echo "vet: web/... and the js/wasm entry are clean"

echo
echo "── the registry's tests, built by TinyGo for wasip1 ──"
# TinyGo puts on the heap values the Go compiler keeps on the stack, so a key
# lookup that copies the key to compare it allocates in the engine and in no
# test go test or tinygo test runs for the host. The registry's tests count
# the runtime's allocations (TestKeyLookupsCompareAKeyWithoutCopyingIt), and
# they hold the engine to that count only when TinyGo builds them for
# WebAssembly, so they are built so here and run under Node's WASI
# (web/engine/wasi.mjs). Nothing else runs Go tests built for WebAssembly.
# The step passes on the binary's exit 0, its closing PASS line and a PASS
# line for that test; anything else fails the build.
tinygo test -c -target=wasip1 -o "$work/registry.test.wasm" ./internal/registry
registry_exit=0
registry=$(node --disable-warning=ExperimentalWarning web/engine/wasi.mjs "$work/registry.test.wasm" "$(pwd)" -test.v 2>&1) || registry_exit=$?
registry_passed=$(grep -c '^--- PASS: ' <<<"$registry" || true)
if [ "$registry_exit" -ne 0 ] || [ "$(tail -n 1 <<<"$registry")" != "PASS" ] \
  || ! grep -q '^--- PASS: TestKeyLookupsCompareAKeyWithoutCopyingIt ' <<<"$registry"; then
  echo "$registry"
  echo "FAIL: the registry's tests built by TinyGo for wasip1 did not pass under Node's WASI: exit $registry_exit, $registry_passed tests passed, their output above"
  exit 1
fi
echo "registry on wasip1: PASS, $registry_passed tests passed under Node's WASI, TestKeyLookupsCompareAKeyWithoutCopyingIt among them; exit 0"

echo
echo "── build ──"
# web/wasm/target.json is TinyGo's wasm target with a 1 MB linear-memory
# stack in place of the toolchain's 64 KB: the readers recurse once per
# nesting level, the entry refuses a document at 1000 levels and a token at
# 500 (internal/report/nesting.go states the trap depths those sit under),
# and the small stack overflowed at 125. The second build, on the stock
# target, is the fixture that proves the loader recovers from a trap; it is
# not the module anyone runs.
#
# -opt=z and wasm-opt -Oz rather than s. With its findings, the engine built
# at s is past the brotli budget above, and z keeps the whole engine in the
# browser within it. z is the slower of the two, and a caller that re-reads a
# policy as it is edited calls the engine on every change, so the time z adds
# is measured with the bytes it saves by the last step below, on every build,
# and the choice can be revisited from numbers.
#
# -panic=trap: a panic is a trap, without its message text, which is the
# only thing given up. It measured about 6.3 KB smaller gzipped, at no
# measurable cost in time, and the loader replaces an instance that trapped
# (web/engine/engine.ts). The trapping fixture is built the same way, so that
# the recovery it proves is the real module's.
#
# The version the findings name is the commit's, as scripts/version.sh
# describes it: the tag alone on a release, as `go install …@v0.2.0` records
# it for the command, and the same rule make release names its files by.
version=$(scripts/version.sh)
export CLOUDARQ_ENGINE_VERSION="$version"
stamp=(-ldflags "-X main.version=$version")
# The custom sections are stripped: wasm-opt drops TinyGo's name section on
# its own and keeps producers and target_features, which no browser reads
# (the custom sections step below holds the module to that). The -opt=s
# build below is stripped the same way, so that what it is compared on is
# the code alone.
strip=(--strip-debug --strip-producers --strip-target-features)
#
# --dae-optimizing runs once before -Oz, where it removes the parameters no
# callee reads, the arguments every caller passes as the same constant and
# the results no caller uses, and -Oz then works on the smaller calls. -Oz
# runs the same pass among its own, so after it the pass finds nothing more
# and the module is the same byte for byte; before it, with version "fixed",
# it took 946 bytes off the brotli size (390,774 to 389,828 with the strip
# above), and twice before it took no more than once. These were measured
# with Binaryen's wasm-opt version 132. TinyGo's release carries a wasm-opt
# of its own, version 116, which answers first when TinyGo's directory comes
# first on the PATH; on 116 this line writes a module 659 bytes larger under
# brotli than it does without the pass, so Binaryen's must come first. The
# -opt=s build below takes the same pass before -Os, for the same reason the
# strip is shared; there it took 850 bytes off.
tinygo build -o "$work/engine.wasm" -target web/wasm/target.json -buildmode=c-shared -scheduler=none -opt=z -no-debug -panic=trap "${stamp[@]}" ./web/wasm
tinygo build -o "$work/trapping.wasm" -target wasm -buildmode=c-shared -scheduler=none -opt=z -no-debug -panic=trap "${stamp[@]}" ./web/wasm
wasm-opt --dae-optimizing -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
  --enable-mutable-globals --enable-reference-types --enable-multivalue \
  "${strip[@]}" "$work/engine.wasm" -o "$work/cloudarq.wasm"
go build -o "$work/native" ./web/wasm/native
echo "built $work/cloudarq.wasm"

echo
echo "── size ──"
raw=$(stat -f %z "$work/cloudarq.wasm" 2>/dev/null || stat -c %s "$work/cloudarq.wasm")
gz=$(gzip -9 -c "$work/cloudarq.wasm" | wc -c | tr -d ' ')
br=$(brotli -q 11 -c "$work/cloudarq.wasm" | wc -c | tr -d ' ')
before=$(stat -f %z "$work/engine.wasm" 2>/dev/null || stat -c %s "$work/engine.wasm")
echo "tinygo:   $before bytes raw"
echo "wasm-opt: $raw bytes raw, $gz bytes gzip -9, $br bytes brotli -q 11"

echo
echo "── the census the engine links ──"
# The engine reads the census through its tenancy sub-package, a few
# kilobytes, and never the census whole, which, the one time the engine
# reached it, took the engine over 400,000 bytes gzipped. The keys below
# are the whole census's and not the sub-package's: each is checked to be
# so, in the census the build read, and a module carrying any of them has
# linked the whole.
census_dir=$(go list -m -f '{{.Dir}}' github.com/CloudArq-net/issuers)
root_keys="vendor_example_note control_test_result discovery_status jwks_status self_hosted_variant aud_evidence subject_examples"
checked=0
for key in $root_keys; do
  if ! grep -q -F "\"$key\"" "$census_dir/issuers.json" || grep -q -F "\"$key\"" "$census_dir/tenancy/tenancy.json"; then
    echo "FAIL: $key is not a key of the census whole alone, so its absence would prove nothing"
    exit 1
  fi
  if grep -a -q -F "$key" "$work/cloudarq.wasm"; then
    echo "FAIL: the engine carries $key, a key of the census whole: the whole census is linked into it"
    exit 1
  fi
  checked=$((checked + 1))
done
if [ "$checked" -eq 0 ]; then
  echo "FAIL: no key of the census whole was looked for, so nothing was examined"
  exit 1
fi
echo "census: none of the $checked keys only the census whole carries is in the engine; it links the tenancy data alone ($census_dir)"

if [ "$br" -gt "$budget_brotli" ]; then
  echo "FAIL: $br bytes brotli exceeds the budget of $budget_brotli"
  exit 1
fi
echo "size: $br bytes brotli is within the budget of $budget_brotli"

echo
echo "── custom sections ──"
# A custom section is a note from the toolchain, not part of the program: a
# browser compiles a module without reading one, and the loader
# (web/engine/engine.ts) asks for none. The names below are the ones the
# shipped module may carry, and the list is empty. "name" would put function
# names in place of indexes in a browser's stack trace, which no reader of
# the explorer sees: a panic is already a trap without its message
# (-panic=trap above). "producers" names the toolchain and
# "target_features" the features it was built with, for a linker; no
# browser reads either. Every section of the module is walked here, each
# custom section's name is held to the list, and the count found under each
# name is held to what WebAssembly's own reader finds under it, so that a
# walk that went wrong cannot print a pass.
kept_custom_sections=""
wasm="$work/cloudarq.wasm" kept="$kept_custom_sections" node --input-type=module -e '
import { readFileSync } from "node:fs";
const { wasm, kept } = process.env;
const allowed = kept.split(/\s+/).filter(Boolean);
const named = allowed.length ? allowed.join(", ") : "none";
const bytes = readFileSync(wasm);
const fail = why => { console.log(`FAIL: ${why}`); process.exit(1); };
const header = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
if (bytes.length < header.length || header.some((b, i) => bytes[i] !== b)) fail(`${wasm} does not begin as a version 1 WebAssembly module, so its sections were not read`);
let at = header.length;
const leb = () => {
  let value = 0;
  for (let shift = 0; shift < 35; shift += 7) {
    if (at >= bytes.length) fail(`a section length runs past the end of the module at byte ${at}`);
    const byte = bytes[at++];
    value += (byte & 0x7f) * 2 ** shift;
    if (!(byte & 0x80)) return value;
  }
  fail(`a section length at byte ${at} is longer than five bytes`);
};
let sections = 0;
const custom = [];
while (at < bytes.length) {
  const id = bytes[at++];
  const size = leb();
  const end = at + size;
  if (end > bytes.length) fail(`section ${sections} claims ${size} bytes, past the end of the module`);
  if (id === 0) {
    const length = leb();
    if (at + length > end) fail(`custom section ${sections} has a name longer than the section`);
    custom.push({ name: new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(at, at + length)), size });
  }
  sections++;
  at = end;
}
if (sections === 0) fail("the module has no section, so nothing was examined");
const module = await WebAssembly.compile(bytes);
for (const { name } of custom) {
  const ours = custom.filter(c => c.name === name).length;
  const browsers = WebAssembly.Module.customSections(module, name).length;
  if (ours !== browsers) fail(`${ours} custom sections named "${name}" were read here and the browser reader finds ${browsers}`);
}
const outside = custom.filter(({ name }) => !allowed.includes(name));
if (outside.length) {
  fail(`the engine carries custom sections the build does not keep: ${outside.map(({ name, size }) => `"${name}" (${size} bytes)`).join(", ")}; the list kept is ${named}`);
}
const carried = custom.length ? custom.map(({ name, size }) => `"${name}" (${size} bytes)`).join(", ") : "none";
console.log(`custom sections: ${carried}, of ${sections} sections in the module; the list kept is ${named}`);
'

echo
echo "── the loader's tests ──"
CLOUDARQ_WASM="$work/cloudarq.wasm" CLOUDARQ_TRAPPING_WASM="$work/trapping.wasm" node --test web/engine/test/*.test.ts

echo
echo "── differential, memory, engine timing, recovery ──"
if ! differential=$(node web/engine/diff.mjs "$work/cloudarq.wasm" "$work/native" "$work" "$work/trapping.wasm" 2>&1); then
  echo "$differential"
  exit 1
fi
echo "$differential"
# where the heap settled is part of this step's output; a step that printed
# nothing about it did not reach it
if ! printf %s "$differential" | grep -qF -- "at or under the"; then
  echo "FAIL: the differential did not report where the largest document settled"
  exit 1
fi

echo
echo "── what -opt=s would cost ──"
# Not spent, and measured rather than remembered: the same engine built for
# speed, its compressed size against the budget and its time on the
# 50-statement policy the differential wrote.
tinygo build -o "$work/engine-s.wasm" -target web/wasm/target.json -buildmode=c-shared -scheduler=none -opt=s -no-debug -panic=trap "${stamp[@]}" ./web/wasm
wasm-opt --dae-optimizing -Os --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
  --enable-mutable-globals --enable-reference-types --enable-multivalue \
  "${strip[@]}" "$work/engine-s.wasm" -o "$work/cloudarq-s.wasm"
br_s=$(brotli -q 11 -c "$work/cloudarq-s.wasm" | wc -c | tr -d ' ')
opt_s="$work/cloudarq-s.wasm" opt_z="$work/cloudarq.wasm" fifty="$work/fifty-statements.json" \
br_s="$br_s" br_z="$br" budget="$budget_brotli" node --input-type=module -e '
import { readFileSync } from "node:fs";
const { loadEngine } = await import("./web/engine/engine.ts");
const { opt_s, opt_z, fifty: fiftyPath, br_s, br_z, budget } = process.env;
const fifty = readFileSync(fiftyPath, "utf8");
const medianMs = async path => {
  const engine = await loadEngine(await WebAssembly.compile(readFileSync(path)));
  for (let i = 0; i < 20; i++) engine.admits(fifty);
  const runs = [];
  for (let i = 0; i < 50; i++) { const t = performance.now(); engine.admits(fifty); runs.push(performance.now() - t); }
  return runs.sort((a, b) => a - b)[25];
};
const s = await medianMs(opt_s);
const z = await medianMs(opt_z);
console.log(`-opt=z, the module:      ${br_z} bytes brotli, admits on 50 statements in node: median ${z.toFixed(2)} ms`);
console.log(`-opt=s, for comparison: ${br_s} bytes brotli, median ${s.toFixed(2)} ms`);
console.log(`the trade: ${br_s - br_z} bytes the module would spend to save ${(z - s).toFixed(2)} ms on every call, against ${budget - br_z} bytes of headroom in the ${budget} byte budget`);
'

echo
echo "the engine: $work/cloudarq.wasm"

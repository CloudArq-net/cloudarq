// Runs a Go test binary that TinyGo built for wasip1 under Node's WASI, and
// exits with the binary's own status. web/engine/build.sh builds the
// registry's tests this way, because TinyGo puts on the heap values the Go
// compiler keeps on the stack, so a test that counts allocations holds the
// engine to its count only when TinyGo built it for WebAssembly.
//
// The repository's root is opened as "/", and the binary starts in "/",
// where ".." is "/" again: the tests' own reads, "../../go.mod" and
// "../../testdata/…" from the package's directory, land on the repository's
// files. The binary is given no environment and no other directory.
//
//   node web/engine/wasi.mjs <test.wasm> <repository root> [test flags]
import { readFileSync } from "node:fs";
import { WASI } from "node:wasi";

const [wasmPath, root, ...flags] = process.argv.slice(2);
if (!wasmPath || !root) {
  console.error("usage: node web/engine/wasi.mjs <test.wasm> <repository root> [test flags]");
  process.exit(2);
}

const wasi = new WASI({
  version: "preview1",
  args: [wasmPath, ...flags],
  env: {},
  preopens: { "/": root },
  returnOnExit: true,
});
const instance = await WebAssembly.instantiate(await WebAssembly.compile(readFileSync(wasmPath)), wasi.getImportObject());
process.exitCode = wasi.start(instance);

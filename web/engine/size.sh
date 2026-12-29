#!/usr/bin/env bash
# Builds the WebAssembly engine as it ships and holds it to its size budget.
# make check runs it, so that a change that takes the browser's engine past
# the budget fails where it is made. web/engine/build.sh builds the same
# module and checks what it answers too.
#
# It needs Go, TinyGo, Binaryen's wasm-opt and brotli, and fails without them.
set -euo pipefail
cd "$(dirname "$0")/../.."
source web/engine/module.sh

# One version string whatever the commit, of the length a release's has: the
# string's own letters move the compressed size by hundreds of bytes, and a
# change must not pass or fail by the name of the commit that holds it.
# build.sh measures the module under the version it ships with.
stamp=(-ldflags "-X main.version=0.0.0")

for tool in tinygo wasm-opt brotli; do
  if ! command -v "$tool" > /dev/null; then
    echo "FAIL: $tool is not installed, so the size of the WebAssembly engine was not measured; CONTRIBUTING.md names what it needs"
    exit 1
  fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build_module z "$work/engine.wasm" "$work/cloudarq.wasm"
br=$(brotli_bytes "$work/cloudarq.wasm")
hold_to_budget "$br"
holds_no_fmt "$work/cloudarq.wasm"

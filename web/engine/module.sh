# How the WebAssembly engine is built and held to its size, sourced by
# web/engine/build.sh, which checks all of it, and by web/engine/size.sh,
# which make check runs, so that both measure the module that ships.

# The most bytes the module may take compressed with brotli -q 11, as
# brotli_bytes measures it. Raising it again needs measured options first:
# what each way of keeping the module within it saves and costs.
budget_brotli=410000

# The version the findings name is the commit's, as scripts/version.sh
# describes it: the tag alone on a release, as `go install …@v0.2.0` records
# it for the command, and the same rule make release names its files by.
version=$(scripts/version.sh)
export CLOUDARQ_ENGINE_VERSION="$version"
stamp=(-ldflags "-X main.version=$version")

# build_module LEVEL TINYGO_OUT OUT builds the engine at optimization LEVEL, z
# for the module that ships and s for what it is compared with, as TinyGo
# writes it and then as wasm-opt does.
#
# web/wasm/target.json is TinyGo's wasm target with a 1 MB linear-memory
# stack in place of the toolchain's 64 KB: the readers recurse once per
# nesting level, the entry refuses a document at 1000 levels and a token at
# 500 (internal/report/nesting.go states the trap depths those sit under),
# and the small stack overflowed at 125. And it starts at 255 pages of memory
# in place of 20: the runtime asks for more by doubling what it has, and 255
# doubled ends at 4,080 MB of the 4,096 a browser may give, where 20 ended at
# 2,560 (web/engine/test/memory.test.ts). Not 256, whose last doubling is the
# whole of 2³² bytes, an end the heap's addresses cannot say.
#
# -opt=z and wasm-opt -Oz rather than s. With its findings, the engine built
# at s is past the budget above, and z keeps the whole engine within it. z is the slower of the two, and a caller that re-reads a
# policy as it is edited calls the engine on every change, so the time z adds
# is measured with the bytes it saves by the last step of web/engine/build.sh,
# and the choice can be revisited from numbers.
#
# -panic=trap: a panic is a trap, without its message text, which is the
# only thing given up. It measured about 6.3 KB smaller gzipped, at no
# measurable cost in time, and the loader replaces an instance that trapped
# (web/engine/engine.ts).
#
# The custom sections are stripped: wasm-opt drops TinyGo's name section on
# its own and keeps producers and target_features, which no browser reads
# (the custom sections step of build.sh holds the module to that).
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
# brotli than it does without the pass, so Binaryen's must come first. Before
# -Os it took 850 bytes off.
build_module() {
  tinygo build -o "$2" -target web/wasm/target.json -buildmode=c-shared -scheduler=none -opt="$1" -no-debug -panic=trap "${stamp[@]}" ./web/wasm
  wasm-opt --dae-optimizing "-O$1" --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
    --enable-mutable-globals --enable-reference-types --enable-multivalue \
    --strip-debug --strip-producers --strip-target-features "$2" -o "$3"
}

# brotli_bytes FILE prints how many bytes FILE takes compressed.
brotli_bytes() {
  brotli -q 11 -c "$1" | wc -c | tr -d ' '
}

# hold_to_budget BYTES fails on a size over the budget, and on 0, which no
# module compresses to: it is a size that was not measured.
hold_to_budget() {
  if [ "$1" -eq 0 ]; then
    echo "FAIL: the module's size was not measured: 0 bytes brotli"
    exit 1
  fi
  if [ "$1" -gt "$budget_brotli" ]; then
    echo "FAIL: $1 bytes brotli exceeds the budget of $budget_brotli"
    exit 1
  fi
  echo "size: $1 bytes brotli is within the budget of $budget_brotli"
}

# holds_no_fmt FILE fails on a module that carries fmt, by whatever road it
# came: a call into a package that imports it brings it, with no import of the
# engine's own to show it. Each of these words is written in fmt's print.go and
# nowhere in the engine.
holds_no_fmt() {
  local word
  for word in '(BADINDEX)' '(BADPREC)' '(NOVERB)' '<nil>'; do
    if ! grep -q -F "$word" "$(go env GOROOT)/src/fmt/print.go"; then
      echo "FAIL: $word is not one of fmt's words, so its absence would prove nothing"
      exit 1
    fi
    if grep -a -q -F "$word" "$1"; then
      echo "FAIL: the module carries $word, one of fmt's words: fmt is linked into it"
      exit 1
    fi
  done
  echo "fmt: none of its words is in the module"
}

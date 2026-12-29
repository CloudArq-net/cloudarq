SHELL := bash
GO    ?= go

# Every target runs the Go that go.mod's toolchain line names. The go command
# takes that line for the least version, so a newer Go installed would run in
# its place, and what it counts, builds or passes is not what a release's does.
# Where the Go installed is another, the go command downloads the one named.
export GOTOOLCHAIN := $(shell awk '$$1 == "toolchain" { print $$2 }' go.mod)
ifeq ($(GOTOOLCHAIN),)
$(error go.mod has no toolchain line, so the Go to run is not known)
endif

# Packages held to 100% statement coverage. Adding one is deliberate.
PURE_PKGS = eval trust parse ring oracle
PKG   := ./...

.PHONY: all build wasm size jsonread test vet purity licence determinism cover collect release check check-go preflight clean

all: check

build:
	$(GO) build $(PKG)

## wasm: the WebAssembly entry, and every package it imports, builds for
## js/wasm with the tinygo tag, so from the files TinyGo compiles, here with
## Go's own compiler. A file TinyGo leaves out (//go:build !tinygo) may
## declare a name that a file it compiles uses; no other target here builds
## with the tag, so this is the one that fails on it. web/engine/build.sh
## builds and checks the module itself, with TinyGo.
# -o /dev/null: the entry is a main package, and the gate keeps no binary.
wasm:
	GOOS=js GOARCH=wasm $(GO) build -tags tinygo -o /dev/null ./web/wasm

## size: the WebAssembly engine, built as it ships, stays within its size
## budget (web/engine/module.sh). It needs TinyGo, Binaryen's wasm-opt and
## brotli, and fails without them: a size nobody measured is not within it.
size:
	@web/engine/size.sh

## jsonread: internal/jsonread reads over encoding/json/jsontext only where
## the jsonv2 experiment builds it, and falls back to encoding/json, in
## older.go, where it does not. The fallback reads the same, but links
## encoding/json's decoder into the WebAssembly engine, about 80 KB brotli,
## and no other check fails. This fails unless both of the jsontext
## reader's files build, for the host and for js/wasm with the tinygo tag.
## It builds the whole module and tests the reader with the experiment off
## too: that is how a toolchain before Go 1.27, which go.mod allows, has it.
JSONREAD_FILES = decoder.go unmarshal.go
jsonread:
	@host=$$($(GO) list -f '{{join .GoFiles " "}}' ./internal/jsonread) || exit 1; \
	wasm=$$(GOOS=js GOARCH=wasm $(GO) list -tags tinygo -f '{{join .GoFiles " "}}' ./internal/jsonread) || exit 1; \
	for f in $(JSONREAD_FILES); do \
		[[ " $$host " == *" $$f "* ]] || { echo "internal/jsonread builds from $$host here, not $$f: is the jsonv2 experiment off?"; exit 1; }; \
		[[ " $$wasm " == *" $$f "* ]] || { echo "internal/jsonread builds from $$wasm for js/wasm with the tinygo tag, not $$f: is the jsonv2 experiment off?"; exit 1; }; \
	done; \
	echo "internal/jsonread builds from $$host here and from $$wasm for js/wasm with the tinygo tag"
	@GOEXPERIMENT=nojsonv2 $(GO) build $(PKG)
	@GOEXPERIMENT=nojsonv2 $(GO) test ./internal/jsonread

vet:
	$(GO) vet $(PKG)

test:
	$(GO) test $(PKG)

## purity: the pure packages (eval, join, parse, registry, report, ring, trust)
## import no package that reaches the network, the filesystem, a subprocess,
## a system call or randomness, except through encoding/json, fmt,
## crypto/sha256 and time; test/arch/purity_test.go lists them.
# go test passes when -run matches no test, so the gate also requires the
# test's own PASS line: a renamed test fails here instead of passing unrun.
purity:
	@out=$$($(GO) test ./test/arch/ -count=1 -run '^TestPureLayersHaveNoIO$$' -v 2>&1); status=$$?; \
	echo "$$out"; \
	if [ $$status -ne 0 ]; then exit $$status; fi; \
	echo "$$out" | grep -q '^--- PASS: TestPureLayersHaveNoIO ' || \
	  { echo "FAIL: TestPureLayersHaveNoIO did not run, so no package was examined"; exit 1; }

## licence: LICENSE is FSL-1.1-ALv2's text, and no file of the release tree
## names the Apache License 2.0 as the engine's own: no package manifest,
## and none of the engine's own words but the sentences
## test/arch/licence_test.go lists. Third-party notices and licence texts
## keep their own licences.
# As purity does, the gate requires each test's own PASS line, so a renamed
# test fails here instead of passing unrun.
licence:
	@out=$$($(GO) test ./test/arch/ -count=1 -run '^(TestTheEngineIsUnderItsOwnLicence|TestEachLicenceClaimIsRefusedForItsOwnReason)$$' -v 2>&1); status=$$?; \
	echo "$$out"; \
	if [ $$status -ne 0 ]; then exit $$status; fi; \
	for test in TestTheEngineIsUnderItsOwnLicence TestEachLicenceClaimIsRefusedForItsOwnReason; do \
	  echo "$$out" | grep -q "^--- PASS: $$test " || \
	    { echo "FAIL: $$test did not run, so the licence was not checked"; exit 1; }; \
	done

## determinism: identical input must produce byte-identical output, in fresh processes.
# DETERMINISM_TESTS is the number of TestDeterminism* tests the tree holds. The gate
# counts what the fresh processes ran and refuses any other number, so a renamed or
# unreachable test fails loudly instead of vanishing from a gate that says "agree".
DETERMINISM_TESTS = 10
# go test builds and links each package's tests once and hands the program to
# this command, which starts it afresh 20 times and stops at the first failure.
IN_FRESH_PROCESSES = sh -c 'for i in \$$(seq 20); do \"\$$0\" \"\$$@\" || exit 1; done'
determinism:
	@out=$$($(GO) test ./... -count=1 -run TestDeterminism -v -exec "$(IN_FRESH_PROCESSES)" 2>&1) || { echo "$$out"; exit 1; }; \
	ran=$$(echo "$$out" | grep -cE '^=== RUN   TestDeterminism[^/]*$$'); \
	if [ "$$ran" -ne $$((20 * $(DETERMINISM_TESTS))) ]; then \
	  echo "determinism: 20 processes ran $$ran TestDeterminism tests, expected 20 times $(DETERMINISM_TESTS) - a test was renamed, dropped or not reached"; exit 1; \
	fi; echo "determinism: 20/20 fresh processes agree, $(DETERMINISM_TESTS) tests each"

# Every package in PURE_PKGS must be at 100% statement coverage: every
# statement of its coverage profile ran. The gate reads the profile itself,
# block by block, since the figure go test prints is rounded to one decimal
# and says 100.0% with one statement of 4,003 never run; it names each block
# that never ran and counts the statements the package leaves uncovered.
# A profile is read only from a run that built every package and passed
# every test: a package that does not compile writes no profile, and
# coverage read beside a failing test measures code that is wrong. Either
# fails the gate, with go test's own output, and so does a run that exits
# cleanly with no profile, with a profile of no statements, which would be
# 100% of nothing, or with a profile the gate cannot read. A PURE_PKGS naming
# no package examines nothing and fails the same way.
#
# UNCOVERED reads one profile: its first line is the mode the recipe asks
# for, mode: atomic, and any other is unreadable; after it, each line is a block,
# file:line.column,line.column, its number of statements and the times it
# ran, the last two being the line's last two fields, so a file name may
# hold spaces. A block is counted once however many lines name it, and ran
# if any of them says it did. A block of no statements, an empty function,
# has nothing to cover and is neither named nor counted.
define UNCOVERED
NR == 1 { if ($$0 != "mode: atomic") { unread = 1; exit 1 }; next }
!match($$0, / [0-9]+ [0-9]+$$/) || substr($$0, 1, RSTART - 1) !~ /.:[0-9]+\.[0-9]+,[0-9]+\.[0-9]+$$/ { unread = 1; exit 1 }
{ key = substr($$0, 1, RSTART - 1); split(substr($$0, RSTART + 1), f, " ") }
!(key in ran) { blocks[n++] = key; size[key] = f[1] + 0 }
{ ran[key] += f[2] }
END {
	if (unread) { print "FAIL: " pkg ": the coverage profile could not be read"; exit 1 }
	for (i = 0; i < n; i++) {
		all += size[blocks[i]]
		if (!ran[blocks[i]] && size[blocks[i]]) { missed += size[blocks[i]]; print pkg ": " blocks[i] " never ran (" size[blocks[i]] (size[blocks[i]] == 1 ? " statement)" : " statements)") }
	}
	if (all == 0) { print "FAIL: " pkg " has no statements, so its coverage measures nothing"; exit 1 }
	if (missed) { print "FAIL: " pkg " must be at 100% statement coverage: " missed " of " all " statements never ran"; exit 1 }
	print pkg ": all " all " statements covered"
}
endef
export UNCOVERED
cover:
	@if [ -z "$(strip $(PURE_PKGS))" ]; then echo "FAIL: PURE_PKGS names no package, so make cover examined nothing"; exit 1; fi
	@fail=0; for pkg in $(PURE_PKGS); do \
	  profile=cover.$$pkg.out; rm -f $$profile; \
	  if ! out=$$($(GO) test ./internal/$$pkg/... -count=1 -coverprofile=$$profile -covermode=atomic 2>&1); then \
	    echo "$$out"; echo "FAIL: internal/$$pkg did not build or a test failed, so its coverage was not measured"; fail=1; \
	  elif [ ! -s $$profile ]; then \
	    echo "FAIL: internal/$$pkg: go test passed and wrote no coverage profile"; fail=1; \
	  elif ! awk -v pkg=internal/$$pkg "$$UNCOVERED" $$profile; then \
	    fail=1; \
	  fi; \
	  rm -f $$profile; \
	done; exit $$fail

## collect: the collector is its own module, so ./... never reaches it; the
## AWS SDK stays out of the engine's build. Its modules are checked against
## go.sum before anything is built from them.
collect:
	cd internal/collect && $(GO) mod verify && $(GO) build ./... && $(GO) vet ./... && $(GO) test -count=1 ./...

## release: the files of a release, VERSION=v0.3.0, under dist/release/<VERSION>:
## the collector (cloudarq-collect_<os>_<arch>) and the command line
## (cloudarq_<os>_<arch>) for macOS, Linux and Windows on Intel and ARM, the
## Windows files ending in .exe, static, built without the build machine's
## paths and without a symbol table; the two install scripts, install.sh
## (Linux and macOS) and install.ps1 (Windows), with VERSION written in
## them; and SHA256SUMS over the fourteen. The collector is stamped with
## VERSION; the command line says the version Go records for the module,
## which at a tag is the tag.
##
## It builds only a tree git status lists nothing for, since Go records a
## binary built from any other tree as modified, and it refuses any binary
## Go recorded as modified all the same. When VERSION is a tag's name, a
## ref of exactly that name, the tag must be on HEAD and the command line
## must record the module at that tag. A name in git describe's form, as
## v0.2.0-1-g670f22d, is no tag, though git resolves it to the commit it
## ends in. A VERSION written as a release's (v1.2.3) must name a tag, so no
## file says a version it was not built from. In every case VERSION must be
## v and what scripts/version.sh prints for HEAD, the one rule that names
## the engine's version: at a release tag, the tag; anywhere else, the
## commit as the script describes it, which builds a rehearsal's files. A
## run that fails or is refused once it has started building leaves no
## files behind.
# GOWORK=off: a go.work file, which git ignores and git status does not
# list, would otherwise build the release from modules the commit does not
# hold. VERSION is read from the environment, where make puts a variable
# given on its command line, and checked before it names a directory.
RELEASE_TARGETS = darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 windows/arm64 windows/amd64
MODULE          = github.com/CloudArq-net/cloudarq
release:
	@set -euo pipefail; export GOWORK=off; \
	version=$${VERSION:-}; \
	if [ -z "$$version" ]; then echo "release: refused: set VERSION, as VERSION=v0.3.0"; exit 2; fi; \
	if ! [[ $$version =~ ^v[0-9A-Za-z][0-9A-Za-z.+_-]*$$ ]]; then \
	  echo "release: refused: VERSION $$version is not v and a version, as v0.3.0"; exit 2; fi; \
	if ! dirty=$$(git status --porcelain --untracked-files=all); then \
	  echo "release: refused: git status failed, and a release is built only from a git work tree"; exit 2; fi; \
	if [ -n "$$dirty" ]; then \
	  echo "release: refused: the tree is not clean, so Go would record every binary as modified; git status lists:"; \
	  printf '%s\n' "$$dirty" | sed 's/^/  /'; exit 1; fi; \
	head=$$(git rev-parse HEAD); \
	if git show-ref --verify --quiet "refs/tags/$$version"; then isref=0; else isref=$$?; fi; \
	if [ $$isref = 0 ]; then \
	  if ! tagged=$$(git rev-parse -q --verify "refs/tags/$$version^{commit}"); then \
	    echo "release: refused: the tag $$version names no commit"; exit 1; fi; \
	  if [ "$$tagged" != "$$head" ]; then \
	    echo "release: refused: the tag $$version is on $$tagged, not on HEAD ($$head)"; exit 1; fi; \
	  ontag=1; \
	elif [ $$isref != 1 ]; then \
	  echo "release: refused: git show-ref failed (exit $$isref), so whether $$version is a tag is not known"; exit 2; \
	elif [[ $$version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$$ ]]; then \
	  echo "release: refused: VERSION $$version is a release's version, and no tag $$version is here to build it from"; exit 1; \
	else \
	  ontag=0; \
	fi; \
	described=v$$(scripts/version.sh); \
	if [ "$$described" != "$$version" ]; then \
	  echo "release: refused: VERSION is $$version, and scripts/version.sh describes HEAD as $$described, the version its files must carry"; exit 1; fi; \
	out=$$PWD/dist/release/$$version; rm -rf "$$out"; mkdir -p "$$out"; \
	finished=0; trap '[ $$finished = 1 ] || rm -rf "$$out"' EXIT; \
	for target in $(RELEASE_TARGETS); do \
	  os=$${target%/*}; arch=$${target#*/}; ext=; [ $$os != windows ] || ext=.exe; \
	  ( cd internal/collect && CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -mod=readonly -buildvcs=true -trimpath \
	      -ldflags "-s -w -X main.version=$${version#v}" -o "$$out/cloudarq-collect_$${os}_$${arch}$$ext" ./cmd/cloudarq-collect ); \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -mod=readonly -buildvcs=true -trimpath \
	      -ldflags "-s -w" -o "$$out/cloudarq_$${os}_$${arch}$$ext" ./cmd/cloudarq; \
	done; \
	for script in install.sh install.ps1; do \
	  marks=$$(grep -c '@VERSION@' "scripts/install/$$script" || true); \
	  if [ "$$marks" != 1 ]; then \
	    echo "release: refused: scripts/install/$$script holds the mark @VERSION@ $${marks:-0} times, not once"; exit 1; fi; \
	  sed "s/@VERSION@/$$version/" "scripts/install/$$script" > "$$out/$$script"; \
	done; \
	count=0; bad=0; \
	for f in "$$out"/cloudarq-collect_* "$$out"/cloudarq_*; do \
	  count=$$((count + 1)); name=$${f##*/}; \
	  modified=$$($(GO) version -m "$$f" | awk -F'\t' '$$2 == "build" && index($$3, "vcs.modified=") == 1 { print substr($$3, 14) }'); \
	  if [ "$$modified" != false ]; then \
	    echo "release: refused: Go recorded $$name as built with vcs.modified=$${modified:-(nothing)}"; bad=1; fi; \
	  if [ $$ontag = 1 ] && [[ $$name == cloudarq_* ]]; then \
	    recorded=$$($(GO) version -m "$$f" | awk -F'\t' '$$2 == "mod" && $$3 == "$(MODULE)" { print $$4 }'); \
	    if [ "$$recorded" != "$$version" ]; then \
	      echo "release: refused: Go recorded $(MODULE) in $$name at '$$recorded', not at the tag $$version"; bad=1; fi; \
	  fi; \
	done; \
	if [ $$count -ne 12 ]; then echo "release: refused: read Go's record of $$count binaries, not 12"; bad=1; fi; \
	if [ $$bad -ne 0 ]; then exit 1; fi; \
	( cd "$$out" && shasum -a 256 $$(ls | LC_ALL=C sort) > SHA256SUMS ); \
	cat "$$out/SHA256SUMS"; \
	if [ $$ontag = 1 ]; then kind="the tag $$version"; else kind="$$version, a rehearsal and not a tag"; fi; \
	finished=1; echo "release: $$count binaries, each recorded unmodified, the two install scripts, and SHA256SUMS in $$out, built from $$kind"

check: check-go size
	@echo "all checks green"

## check-go: every check that needs Go alone, for a machine without TinyGo.
## The release workflow runs it: a release's files hold no WebAssembly engine.
check-go: build wasm jsonread vet test purity licence determinism cover collect

## preflight: run before every push. A commit is recoverable; a pushed secret is not.
preflight: check
	@./scripts/preflight.sh

clean:
	rm -f cover.*.out
	rm -rf dist bin

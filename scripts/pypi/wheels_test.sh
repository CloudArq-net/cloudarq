#!/usr/bin/env bash
# wheels_test.sh holds scripts/pypi/wheels.py to what pip install cloudarq
# promises, against a folder that stands in for a release: six small
# programs built here by Go for macOS, Linux and Windows on Intel and ARM,
# named as a release names its command lines, and a SHA256SUMS over them.
#
#   - it writes one wheel for each of the six, named for the platforms pip
#     installs it on: macOS from the version the binary itself names as its
#     least (read from the binary, 13.0 for Go 1.27), any Linux with glibc
#     or musl, and Windows; each wheel holds the release's binary byte for
#     byte as the one script it installs, executable, the licence and the
#     notice, and a RECORD whose sums are the files' own;
#   - two runs write the same wheels, byte for byte;
#   - pip installs this machine's wheel into a fresh virtual environment,
#     with no index: cloudarq is then the release's binary, says the
#     release's version, and pip uninstall takes it off again;
#   - the release's own step that installs the wheel on Linux and macOS,
#     read from release.yml and run as GitHub runs it, passes on these
#     wheels by hand and on their tag, and stops on a wheel whose version is
#     not the tag's or whose binary is not the one install.sh installed;
#   - a rehearsal's version, as git describe gives it, becomes a version
#     PyPI refuses (a local one), so a rehearsal's wheel can never be
#     published; any other version is refused;
#   - a binary whose SHA-256 is not the one SHA256SUMS names, a binary
#     missing, a binary SHA256SUMS does not name, and a binary built for
#     another platform than its name says each stop it with a line that
#     names the file, and no wheel is written;
#   - a macOS binary that names 14.2 as its least version is tagged 14_0.
#
# usage: scripts/pypi/wheels_test.sh
set -uo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
wheels=$here/wheels.py
tmp=$(mktemp -d "${TMPDIR:-/tmp}/wheels_test.XXXXXX") || { echo "wheels_test: mktemp failed" >&2; exit 2; }
trap 'rm -rf "$tmp"' EXIT

for tool in go python3 shasum unzip cmp; do
  command -v "$tool" > /dev/null || { echo "wheels_test: $tool is not on PATH" >&2; exit 2; }
done
case $(uname -s) in Linux) os=linux ;; Darwin) os=darwin ;; *) echo "wheels_test: runs on Linux or macOS" >&2; exit 2 ;; esac
arch=$(go env GOARCH) || exit 2

cases=0
failed=0
ok() { cases=$((cases + 1)); }
bad() { cases=$((cases + 1)); failed=$((failed + 1)); echo "FAIL: $*" >&2; }

# ── the release that stands in for one ─────────────────────────────────────

src=$tmp/src
mkdir -p "$src"
cat > "$src/main.go" << 'EOF'
package main

import (
	"fmt"
	"os"
)

var version = "unset"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("cloudarq " + version)
		return
	}
	os.Exit(3)
}
EOF
printf 'module example.com/stand\n\ngo 1.24\n' > "$src/go.mod"
release=$tmp/release
mkdir -p "$release"
targets="darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 windows/arm64 windows/amd64"
for t in $targets; do
  o=${t%/*} a=${t#*/} ext=
  [ "$o" != windows ] || ext=.exe
  (cd "$src" && GOWORK=off GOFLAGS='' GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=$o GOARCH=$a \
    go build -trimpath -ldflags '-s -w -X main.version=1.2.3' -o "$release/cloudarq_${o}_$a$ext" .) ||
    { echo "wheels_test: go build for $t failed" >&2; exit 2; }
done
printf 'stands in for an install script\n' > "$release/install.sh"

# sums <folder>: SHA256SUMS over every other file there, as make release
# writes it.
sums() {
  local f
  (cd "$1" && for f in *; do [ "$f" = SHA256SUMS ] || shasum -a 256 -- "$f"; done) > "$tmp/sums.new" &&
    mv "$tmp/sums.new" "$1/SHA256SUMS"
}
sums "$release"

# run <out> <args...>: wheels.py's exit status in $out.status, its output
# in $out.log.
run() {
  local out=$1
  shift
  python3 -I "$wheels" "$@" > "$out.log" 2>&1
  echo $? > "$out.status"
}

# ── the six wheels ─────────────────────────────────────────────────────────

out=$tmp/out
run "$tmp/good" v1.2.3 "$release" "$out"
if [ "$(cat "$tmp/good.status")" != 0 ]; then
  bad "wheels.py v1.2.3 exited $(cat "$tmp/good.status"): $(cat "$tmp/good.log")"
  echo "wheels_test: $failed of $cases cases failed" >&2
  exit 1
fi
ok

linux_tags() { echo "manylinux_2_17_$1.manylinux2014_$1.musllinux_1_1_$1"; }
want="cloudarq-1.2.3-py3-none-macosx_13_0_arm64.whl
cloudarq-1.2.3-py3-none-macosx_13_0_x86_64.whl
cloudarq-1.2.3-py3-none-$(linux_tags aarch64).whl
cloudarq-1.2.3-py3-none-$(linux_tags x86_64).whl
cloudarq-1.2.3-py3-none-win_amd64.whl
cloudarq-1.2.3-py3-none-win_arm64.whl"
got=$(cd "$out" && ls | LC_ALL=C sort)
[ "$got" = "$want" ] && ok || bad "the wheels are:
$got
want:
$want"

# Each wheel: its files, the binary byte for byte and executable, RECORD
# true to them, WHEEL naming the tags its file name does, METADATA naming
# the project and the version.
for whl in "$out"/*.whl; do
  name=${whl##*/}
  tags=${name#cloudarq-1.2.3-py3-none-}
  tags=${tags%.whl}
  case $tags in
    macosx_*_arm64) file=cloudarq_darwin_arm64 exe=cloudarq ;;
    macosx_*_x86_64) file=cloudarq_darwin_amd64 exe=cloudarq ;;
    manylinux_*_aarch64*) file=cloudarq_linux_arm64 exe=cloudarq ;;
    manylinux_*_x86_64*) file=cloudarq_linux_amd64 exe=cloudarq ;;
    win_arm64) file=cloudarq_windows_arm64.exe exe=cloudarq.exe ;;
    win_amd64) file=cloudarq_windows_amd64.exe exe=cloudarq.exe ;;
    *) bad "$name: no binary is known for $tags"; continue ;;
  esac
  listed=$(unzip -Z1 "$whl" | LC_ALL=C sort)
  want_listed=$(printf '%s\n' "cloudarq-1.2.3.data/scripts/$exe" cloudarq-1.2.3.dist-info/METADATA \
    cloudarq-1.2.3.dist-info/RECORD cloudarq-1.2.3.dist-info/WHEEL \
    cloudarq-1.2.3.dist-info/licenses/LICENSE cloudarq-1.2.3.dist-info/licenses/NOTICE | LC_ALL=C sort)
  [ "$listed" = "$want_listed" ] && ok || bad "$name holds: $(echo $listed); want: $(echo $want_listed)"
  unzip -p "$whl" "cloudarq-1.2.3.data/scripts/$exe" > "$tmp/inside" &&
    cmp -s "$tmp/inside" "$release/$file" && ok || bad "$name: its $exe is not the release's $file"
  unzip -p "$whl" cloudarq-1.2.3.dist-info/licenses/LICENSE | cmp -s - "$root/LICENSE" && ok ||
    bad "$name: its LICENSE is not the repository's"
  checked=$(python3 -I - "$whl" "$tags" "$exe" << 'EOF'
import base64, hashlib, sys, zipfile
whl, tags, exe = sys.argv[1:]
z = zipfile.ZipFile(whl)
problems = []
info = z.getinfo("cloudarq-1.2.3.data/scripts/" + exe)
if (info.external_attr >> 16) & 0o777 != 0o755:
    problems.append("%s has mode %o, not 755" % (exe, (info.external_attr >> 16) & 0o777))
rows = [l.split(",") for l in z.read("cloudarq-1.2.3.dist-info/RECORD").decode().splitlines()]
seen = set()
for path, digest, size in rows:
    seen.add(path)
    if path == "cloudarq-1.2.3.dist-info/RECORD":
        if digest or size:
            problems.append("RECORD sums itself")
        continue
    data = z.read(path)
    sha = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    if digest != sha or size != str(len(data)):
        problems.append("RECORD says %s %s for %s, which is %s %d" % (digest, size, path, sha, len(data)))
if seen != set(z.namelist()):
    problems.append("RECORD names %s, the wheel holds %s" % (sorted(seen), sorted(z.namelist())))
wheel = z.read("cloudarq-1.2.3.dist-info/WHEEL").decode().splitlines()
want_tags = ["Tag: py3-none-" + t for t in tags.split(".")]
if [l for l in wheel if l.startswith("Tag: ")] != want_tags:
    problems.append("WHEEL tags %s, want %s" % ([l for l in wheel if l.startswith("Tag: ")], want_tags))
if "Root-Is-Purelib: false" not in wheel or "Wheel-Version: 1.0" not in wheel:
    problems.append("WHEEL is %s" % wheel)
meta = z.read("cloudarq-1.2.3.dist-info/METADATA").decode().split("\n\n", 1)[0].splitlines()
for line in ("Metadata-Version: 2.4", "Name: cloudarq", "Version: 1.2.3",
             "License-Expression: FSL-1.1-ALv2", "License-File: LICENSE", "License-File: NOTICE"):
    if line not in meta:
        problems.append("METADATA has no line %r" % line)
print("; ".join(problems) or "ok")
EOF
)
  [ "$checked" = ok ] && ok || bad "$name: $checked"
done

# Two runs, the same bytes.
run "$tmp/again" v1.2.3 "$release" "$tmp/out2"
same=0
for whl in "$out"/*.whl; do cmp -s "$whl" "$tmp/out2/${whl##*/}" && same=$((same + 1)); done
[ "$(cat "$tmp/again.status")" = 0 ] && [ "$same" = 6 ] && ok ||
  bad "a second run wrote $same of 6 wheels the same, exit $(cat "$tmp/again.status")"

# ── pip installs this machine's wheel, and takes it off ───────────────────

case $os/$arch in
  darwin/arm64) platform='macosx_*_arm64' ;;
  darwin/amd64) platform='macosx_*_x86_64' ;;
  linux/arm64) platform='manylinux_*_aarch64' ;;
  linux/amd64) platform='manylinux_*_x86_64' ;;
esac
mine=
for whl in "$out"/*.whl; do
  # shellcheck disable=SC2254 # $platform is a pattern
  case ${whl##*/} in *-$platform.whl) mine=$whl ;; esac
done
venv=$tmp/venv
if ! python3 -m venv "$venv" > "$tmp/venv.log" 2>&1; then
  bad "python3 -m venv failed: $(cat "$tmp/venv.log")"
else
  PIP_DISABLE_PIP_VERSION_CHECK=1 "$venv/bin/python" -m pip install --no-index --no-deps "$mine" > "$tmp/pip.log" 2>&1 &&
    ok || bad "pip install ${mine##*/} failed: $(cat "$tmp/pip.log")"
  cmp -s "$venv/bin/cloudarq" "$release/cloudarq_${os}_$arch" && ok ||
    bad "pip put no copy of the release's cloudarq_${os}_$arch at $venv/bin/cloudarq"
  said=$("$venv/bin/cloudarq" --version 2>&1)
  [ "$said" = "cloudarq 1.2.3" ] && ok || bad "the installed cloudarq says '$said', not 'cloudarq 1.2.3'"
  PIP_DISABLE_PIP_VERSION_CHECK=1 "$venv/bin/python" -m pip uninstall -y cloudarq > "$tmp/pip-un.log" 2>&1 &&
    [ ! -e "$venv/bin/cloudarq" ] && ok || bad "pip uninstall left $venv/bin/cloudarq: $(cat "$tmp/pip-un.log")"
fi

# ── the release's own step ─────────────────────────────────────────────────

# release.yml has the step twice under one name: first for Linux and macOS,
# then for Windows.
awk -v name="      - name: pip installs the run's wheel for this machine, holding the same binary" '
  $0 == name { found = 1; next }
  found && /^      - / { exit }
  body { sub(/^          /, ""); print }
  found && $0 == "        run: |" { body = 1 }
' "$root/.github/workflows/release.yml" > "$tmp/step.sh"
[ -s "$tmp/step.sh" ] && ok || bad "release.yml has no step that installs the run's wheel by pip"

# step <case> <exit status> <ref type> <version> <binary install.sh installed>
# <what it says>
step() {
  local name=$1 want=$2 at=$tmp/step-$1 got
  mkdir -p "$at/runner/bin" && cp -R "$out" "$at/wheels" && cp -R "$release" "$at/release" &&
    cp "$release/$5" "$at/runner/bin/cloudarq"
  (cd "$at" && env RUNNER_TEMP="$at/runner" GITHUB_REF_TYPE="$3" VERSION="$4" PIP_DISABLE_PIP_VERSION_CHECK=1 \
    bash --noprofile --norc -e -o pipefail "$tmp/step.sh") > "$at/log" 2>&1
  got=$?
  [ "$got" = "$want" ] && grep -q -- "$6" "$at/log" && ok ||
    bad "the release's pip step, $name: exit $got, want $want and '$6': $(cat "$at/log")"
}
step by-hand 0 branch v1.2.3-4-gabcdef0 "cloudarq_${os}_$arch" '^cloudarq 1.2.3$'
step on-its-tag 0 tag v1.2.3 "cloudarq_${os}_$arch" '^cloudarq 1.2.3$'
step on-another-tag 1 tag v1.2.4 "cloudarq_${os}_$arch" "not 'cloudarq 1.2.4'"
step another-binary 1 branch v1.2.3 cloudarq_windows_arm64.exe differ

# ── versions ───────────────────────────────────────────────────────────────

run "$tmp/rehearsal" v1.2.3-4-gabcdef0 "$release" "$tmp/out-rehearsal"
n=0
for whl in "$tmp"/out-rehearsal/cloudarq-1.2.3.post4+gabcdef0-py3-none-*.whl; do [ ! -e "$whl" ] || n=$((n + 1)); done
[ "$(cat "$tmp/rehearsal.status")" = 0 ] && [ "$n" = 6 ] && ok ||
  bad "a rehearsal's v1.2.3-4-gabcdef0 wrote $n wheels as 1.2.3.post4+gabcdef0, exit $(cat "$tmp/rehearsal.status"): $(cat "$tmp/rehearsal.log")"

for v in 1.2.3 v1.2 v1.2.3-rc1 v1.2.3-4-gabcdef0-dirty v01.2.3 'v1.2.3 '; do
  run "$tmp/version" "$v" "$release" "$tmp/out-version"
  [ "$(cat "$tmp/version.status")" = 2 ] && [ ! -e "$tmp/out-version" ] && ok ||
    bad "version '$v': exit $(cat "$tmp/version.status"), want 2 and no folder: $(cat "$tmp/version.log")"
done

run "$tmp/exists" v1.2.3 "$release" "$out"
[ "$(cat "$tmp/exists.status")" = 2 ] && grep -q 'already exists' "$tmp/exists.log" && ok ||
  bad "an out folder that exists: exit $(cat "$tmp/exists.status"), want 2: $(cat "$tmp/exists.log")"

# ── what stops it ──────────────────────────────────────────────────────────

# refused <case> <file it must name> <release folder>
refused() {
  local name=$1 file=$2 dir=$3
  run "$tmp/$name" v1.2.3 "$dir" "$tmp/out-$name"
  if [ "$(cat "$tmp/$name.status")" = 1 ] && grep -q -- "$file" "$tmp/$name.log" &&
    [ -z "$(ls "$tmp/out-$name" 2> /dev/null)" ]; then
    ok
  else
    bad "$name: exit $(cat "$tmp/$name.status"), want 1 naming $file and no wheel: $(cat "$tmp/$name.log"); wrote: $(ls "$tmp/out-$name" 2> /dev/null)"
  fi
}

# copy <folder>: a copy of the release to change.
copy() { rm -rf "$1" && cp -R "$release" "$1"; }

copy "$tmp/wrong-sum"
awk '$2 == "cloudarq_linux_arm64" { $1 = sprintf("%064d", 0) } { print $1 "  " $2 }' \
  "$release/SHA256SUMS" > "$tmp/wrong-sum/SHA256SUMS"
refused wrong-sum cloudarq_linux_arm64 "$tmp/wrong-sum"

copy "$tmp/missing"
rm "$tmp/missing/cloudarq_windows_arm64.exe"
refused missing cloudarq_windows_arm64.exe "$tmp/missing"

copy "$tmp/unnamed"
grep -v ' cloudarq_darwin_amd64$' "$release/SHA256SUMS" > "$tmp/unnamed/SHA256SUMS"
refused unnamed cloudarq_darwin_amd64 "$tmp/unnamed"

copy "$tmp/swapped"
cp "$release/cloudarq_linux_amd64" "$tmp/swapped/cloudarq_darwin_arm64"
sums "$tmp/swapped"
refused swapped cloudarq_darwin_arm64 "$tmp/swapped"

copy "$tmp/swapped-arch"
cp "$release/cloudarq_windows_amd64.exe" "$tmp/swapped-arch/cloudarq_windows_arm64.exe"
sums "$tmp/swapped-arch"
refused swapped-arch cloudarq_windows_arm64.exe "$tmp/swapped-arch"

# ── the least macOS, read from the binary ──────────────────────────────────

copy "$tmp/minos"
python3 -I - "$tmp/minos/cloudarq_darwin_arm64" << 'EOF'
import struct, sys
path = sys.argv[1]
b = bytearray(open(path, "rb").read())
ncmds = struct.unpack_from("<I", b, 16)[0]
off = 32
for _ in range(ncmds):
    cmd, size = struct.unpack_from("<II", b, off)
    if cmd == 0x32:  # LC_BUILD_VERSION: platform, then minos
        struct.pack_into("<I", b, off + 12, (14 << 16) | (2 << 8))
        break
    off += size
else:
    sys.exit("no LC_BUILD_VERSION in " + path)
open(path, "wb").write(bytes(b))
EOF
sums "$tmp/minos"
run "$tmp/minos-run" v1.2.3 "$tmp/minos" "$tmp/out-minos"
[ "$(cat "$tmp/minos-run.status")" = 0 ] && [ -e "$tmp/out-minos/cloudarq-1.2.3-py3-none-macosx_14_0_arm64.whl" ] && ok ||
  bad "a binary naming macOS 14.2: exit $(cat "$tmp/minos-run.status"), wrote $(ls "$tmp/out-minos" 2> /dev/null | tr '\n' ' '): $(cat "$tmp/minos-run.log")"

if [ "$failed" -ne 0 ]; then
  echo "wheels_test: $failed of $cases cases failed" >&2
  exit 1
fi
echo "wheels_test: $cases cases, each as expected"

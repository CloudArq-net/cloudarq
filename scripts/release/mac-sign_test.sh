#!/usr/bin/env bash
# mac-sign_test.sh holds scripts/release/mac-sign.sh to what the release
# workflow's macOS job needs from it, on any machine: security, codesign and
# xcrun are stand-ins put first on PATH, which record how they were called
# and never touch a keychain of this machine, and the release folder is
# fifteen small files named as make release names them, with SHA256SUMS.
#
#   - with none of the six Apple secrets set, it signs nothing, says so in
#     a warning, writes signed=false to GITHUB_OUTPUT, calls none of the
#     three and leaves every file as it was: a release without the Apple
#     account goes on, its macOS files unsigned;
#   - with some set and not all, it stops and names the ones missing, and
#     changes nothing; so it does with a team or key ID not in Apple's form,
#     a notary key that is not a private key, a release folder missing a
#     macOS binary, and a SHA256SUMS that does not confirm the folder;
#   - with all six, it imports the Developer ID into a keychain of its own,
#     signs the four macOS binaries (the command line and the collector, on
#     Intel and ARM) with the hardened runtime and a secure timestamp, by
#     the one Developer ID Application identity of the team, sends them to
#     Apple's notary service and waits; when Apple accepts them, the four
#     signed files replace the four in the folder, the other ten files are
#     left byte for byte, SHA256SUMS is written again over the fourteen,
#     and signed=true is written to GITHUB_OUTPUT;
#   - when Apple does not accept them, or no identity or two of the team are
#     found, it stops, prints Apple's log, and leaves the folder as it was;
#   - whatever happens after the keychain is made, the keychain is deleted
#     and the keychain search list is put back.
#
# usage: scripts/release/mac-sign_test.sh
set -uo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
sign=$here/mac-sign.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/mac-sign_test.XXXXXX") || { echo "mac-sign_test: mktemp failed" >&2; exit 2; }
trap 'rm -rf "$tmp"' EXIT

cases=0
failed=0
ok() { cases=$((cases + 1)); }
bad() { cases=$((cases + 1)); failed=$((failed + 1)); echo "FAIL: $*" >&2; }

# ── the stand-ins ──────────────────────────────────────────────────────────

fakes=$tmp/fakes
mkdir -p "$fakes"
cat > "$fakes/security" << 'EOF'
#!/usr/bin/env bash
echo "security $*" >> "$FAKE_CALLS"
case $1 in
  find-identity)
    echo "  1) 1111111111111111111111111111111111111111 \"Apple Development: Someone (ZZZZZZZZZZ)\""
    echo "  2) 2222222222222222222222222222222222222222 \"Developer ID Application: Example Corp (ABCDE12345)\""
    [ "${FAKE_IDENTITIES:-1}" != 2 ] || echo "  3) 3333333333333333333333333333333333333333 \"Developer ID Application: Example Corp (ABCDE12345)\""
    [ "${FAKE_IDENTITIES:-1}" != 0 ] || true
    echo "     2 valid identities found" ;;
  list-keychains)
    [ "${2:-}" = -d ] && [ "${4:-}" != -s ] && echo '    "/Library/Keychains/login.keychain-db"' ;;
esac
exit 0
EOF
cat > "$fakes/codesign" << 'EOF'
#!/usr/bin/env bash
echo "codesign $*" >> "$FAKE_CALLS"
file=${!#}
case " $* " in
  *" --sign "*) printf 'signed by the stand-in\n' >> "$file" ;;
  *" --verify "*) exit 0 ;;
  *" -dvv "*)
    {
      echo "Executable=$file"
      echo "CodeDirectory v=20500 size=100 flags=0x10000(runtime) hashes=1+7 location=embedded"
      echo "Authority=Developer ID Application: Example Corp (ABCDE12345)"
      echo "Authority=Developer ID Certification Authority"
      echo "Authority=Apple Root CA"
      echo "Timestamp=20 Dec 2026 at 12:00:00"
      echo "TeamIdentifier=ABCDE12345"
    } >&2 ;;
esac
exit 0
EOF
cat > "$fakes/xcrun" << 'EOF'
#!/usr/bin/env bash
echo "xcrun $*" >> "$FAKE_CALLS"
[ "$1" = notarytool ] || exit 1
case $2 in
  submit)
    unzip -Z1 "$3" | LC_ALL=C sort > "$FAKE_CALLS.zipped"
    echo "{\"id\":\"00000000-0000-0000-0000-000000000001\",\"status\":\"${FAKE_NOTARY:-Accepted}\",\"message\":\"stand-in\"}" ;;
  log) echo "the stand-in notary log" ;;
esac
exit 0
EOF
chmod +x "$fakes"/*

# ── a release folder ───────────────────────────────────────────────────────

release=$tmp/release
mkdir -p "$release"
for t in darwin_arm64 darwin_amd64 linux_arm64 linux_amd64 windows_arm64.exe windows_amd64.exe; do
  printf 'collector %s\n' "$t" > "$release/cloudarq-collect_$t"
  printf 'command line %s\n' "$t" > "$release/cloudarq_$t"
done
printf 'install.sh\n' > "$release/install.sh"
printf 'install.ps1\n' > "$release/install.ps1"
(cd "$release" && for f in *; do shasum -a 256 -- "$f"; done) > "$tmp/sums" && mv "$tmp/sums" "$release/SHA256SUMS"

macs="cloudarq-collect_darwin_amd64 cloudarq-collect_darwin_arm64 cloudarq_darwin_amd64 cloudarq_darwin_arm64"
# Text in the form of an App Store Connect API key (a PEM block), made for
# this test and no key. The kind is a word of its own so that no line here
# reads as a key's first line.
kind=PRIVATE
notary_key=$(printf '%s\n' "-----BEGIN $kind KEY-----" 'c3RhbmQtaW4gb25seSwgbm90IGEga2V5' "-----END $kind KEY-----")
all=(
  "APPLE_DEVELOPER_ID_P12=$(printf 'not a certificate' | base64)"
  "APPLE_DEVELOPER_ID_P12_PASSWORD=a password"
  "APPLE_TEAM_ID=ABCDE12345"
  "APPLE_NOTARY_KEY=$notary_key"
  "APPLE_NOTARY_KEY_ID=KEY1234567"
  "APPLE_NOTARY_ISSUER_ID=00000000-0000-0000-0000-00000000abcd"
)

# run <case> <folder> [NAME=value ...]: mac-sign.sh on a fresh copy of
# <folder> at $tmp/<case>/release, with only the given Apple secrets set
# and the stand-ins first on PATH; its exit status in $tmp/<case>/status,
# its output in .../log, GITHUB_OUTPUT in .../output, the calls in
# .../calls.
run() {
  local name=$1 from=$2
  shift 2
  mkdir -p "$tmp/$name"
  cp -R "$from" "$tmp/$name/release"
  : > "$tmp/$name/output"
  : > "$tmp/$name/calls"
  env -u APPLE_DEVELOPER_ID_P12 -u APPLE_DEVELOPER_ID_P12_PASSWORD -u APPLE_TEAM_ID \
    -u APPLE_NOTARY_KEY -u APPLE_NOTARY_KEY_ID -u APPLE_NOTARY_ISSUER_ID \
    PATH="$fakes:$PATH" GITHUB_OUTPUT="$tmp/$name/output" FAKE_CALLS="$tmp/$name/calls" \
    TMPDIR="$tmp/$name" "$@" bash "$sign" "$tmp/$name/release" > "$tmp/$name/log" 2>&1
  echo $? > "$tmp/$name/status"
}

# unchanged <case>: the folder is the release's, byte for byte.
unchanged() { diff -r "$release" "$tmp/$1/release" > /dev/null; }
said() { cat "$tmp/$1/log"; }
status() { cat "$tmp/$1/status"; }

# ── none set: a release goes on, unsigned ─────────────────────────────────

run none "$release"
[ "$(status none)" = 0 ] && ok || bad "none set: exit $(status none), want 0: $(said none)"
grep -q '^::warning::.*not signed' "$tmp/none/log" && ok || bad "none set: no warning that the files are not signed: $(said none)"
[ "$(cat "$tmp/none/output")" = signed=false ] && ok || bad "none set: GITHUB_OUTPUT holds '$(cat "$tmp/none/output")', want signed=false"
unchanged none && [ ! -s "$tmp/none/calls" ] && ok || bad "none set: the folder changed, or it called: $(cat "$tmp/none/calls")"

# ── some set, not all ──────────────────────────────────────────────────────

for i in 0 1 2 3 4 5; do
  missing=${all[$i]%%=*}
  some=()
  for j in 0 1 2 3 4 5; do [ "$j" = "$i" ] || some+=("${all[$j]}"); done
  run "without-$missing" "$release" "${some[@]}"
  if [ "$(status "without-$missing")" = 1 ] && grep -q "$missing" "$tmp/without-$missing/log" &&
    unchanged "without-$missing" && [ ! -s "$tmp/without-$missing/calls" ] &&
    ! grep -q 'signed=true' "$tmp/without-$missing/output"; then
    ok
  else
    bad "without $missing: exit $(status "without-$missing"), want 1 naming it and nothing called or changed: $(said "without-$missing")"
  fi
done

# refused <case> <what the log must say> <folder> [NAME=value ...]
refused() {
  local name=$1 want=$2 from=$3
  shift 3
  run "$name" "$from" "$@"
  if [ "$(status "$name")" = 1 ] && grep -q -- "$want" "$tmp/$name/log" && unchanged_from "$name" "$from" &&
    ! grep -q 'signed=true' "$tmp/$name/output"; then
    ok
  else
    bad "$name: exit $(status "$name"), want 1 saying '$want' and the folder as it was: $(said "$name")"
  fi
}
unchanged_from() { diff -r "$2" "$tmp/$1/release" > /dev/null; }

# with <NAME> <value>: the six secrets in one_changed, NAME's value
# changed to value.
with() {
  local kv
  one_changed=()
  for kv in "${all[@]}"; do
    if [ "${kv%%=*}" = "$1" ]; then one_changed+=("$1=$2"); else one_changed+=("$kv"); fi
  done
}
with APPLE_TEAM_ID 'Example Corp'
refused bad-team APPLE_TEAM_ID "$release" "${one_changed[@]}"
with APPLE_NOTARY_KEY_ID 'key-1'
refused bad-key-id APPLE_NOTARY_KEY_ID "$release" "${one_changed[@]}"
with APPLE_NOTARY_ISSUER_ID 'issuer'
refused bad-issuer APPLE_NOTARY_ISSUER_ID "$release" "${one_changed[@]}"
with APPLE_NOTARY_KEY 'not a key'
refused bad-key APPLE_NOTARY_KEY "$release" "${one_changed[@]}"
[ ! -s "$tmp/bad-key/calls" ] && ok || bad "a bad notary key: it called $(cat "$tmp/bad-key/calls")"

cp -R "$release" "$tmp/from-no-mac"
rm "$tmp/from-no-mac/cloudarq_darwin_amd64"
refused no-mac cloudarq_darwin_amd64 "$tmp/from-no-mac" "${all[@]}"
[ ! -s "$tmp/no-mac/calls" ] && ok || bad "a folder missing a macOS binary: it called $(cat "$tmp/no-mac/calls")"

cp -R "$release" "$tmp/from-wrong-sum"
printf 'changed\n' >> "$tmp/from-wrong-sum/cloudarq_linux_amd64"
refused wrong-sum SHA256SUMS "$tmp/from-wrong-sum" "${all[@]}"
[ ! -s "$tmp/wrong-sum/calls" ] && ok || bad "a SHA256SUMS that does not confirm: it called $(cat "$tmp/wrong-sum/calls")"

# ── all six: signed, notarised, summed again ───────────────────────────────

run signed "$release" "${all[@]}"
[ "$(status signed)" = 0 ] && ok || bad "all set: exit $(status signed), want 0: $(said signed)"
[ "$(cat "$tmp/signed/output")" = signed=true ] && ok || bad "all set: GITHUB_OUTPUT holds '$(cat "$tmp/signed/output")', want signed=true"
changed=$(cd "$release" && for f in *; do cmp -s "$f" "$tmp/signed/release/$f" || echo "$f"; done | tr '\n' ' ')
[ "$changed" = "SHA256SUMS $macs " ] && ok || bad "all set: the files that changed are '$changed', want SHA256SUMS and the four macOS binaries"
confirmed=$(cd "$tmp/signed/release" && shasum -a 256 -c SHA256SUMS 2>&1 | grep -c ': OK$')
named=$(awk '{ print $2 }' "$tmp/signed/release/SHA256SUMS" | tr '\n' ' ')
[ "$confirmed" = 14 ] && [ "$named" = "$(awk '{ print $2 }' "$release/SHA256SUMS" | tr '\n' ' ')" ] && ok ||
  bad "all set: SHA256SUMS confirms $confirmed of 14, and names $named"
calls=$tmp/signed/calls
for m in $macs; do
  grep -q "^codesign .*--options runtime .*--timestamp .*--sign 2222222222222222222222222222222222222222 .*/$m\$" "$calls" && ok ||
    bad "all set: $m was not signed with the hardened runtime, a timestamp and the team's Developer ID: $(grep codesign "$calls")"
done
[ "$(grep -c '^codesign .*--sign' "$calls")" = 4 ] && ok || bad "all set: codesign signed $(grep -c '^codesign .*--sign' "$calls") files, not 4"
grep -q '^xcrun notarytool submit .* --wait' "$calls" && ok || bad "all set: no notarytool submit --wait: $(grep xcrun "$calls")"
[ "$(cat "$calls.zipped" 2> /dev/null | tr '\n' ' ')" = "$macs " ] && ok ||
  bad "all set: the notary was sent '$(cat "$calls.zipped" 2> /dev/null | tr '\n' ' ')', want the four macOS binaries"
grep -q '^security import .* -T /usr/bin/codesign' "$calls" && grep -q '^security delete-keychain ' "$calls" &&
  [ "$(grep -c '^security list-keychains -d user -s' "$calls")" = 2 ] && ok ||
  bad "all set: the keychain was not imported into, put back from the search list and deleted: $(grep security "$calls")"
grep -q 'a password\|c3RhbmQtaW4' "$tmp/signed/log" && bad "all set: the log shows a secret: $(said signed)" || ok

# ── Apple says no; no identity; two ────────────────────────────────────────

run rejected "$release" "${all[@]}" FAKE_NOTARY=Invalid
[ "$(status rejected)" = 1 ] && unchanged rejected && grep -q 'the stand-in notary log' "$tmp/rejected/log" &&
  ! grep -q 'signed=true' "$tmp/rejected/output" && ok ||
  bad "notary Invalid: exit $(status rejected), want 1, Apple's log, the folder as it was: $(said rejected)"
grep -q '^security delete-keychain ' "$tmp/rejected/calls" && ok || bad "notary Invalid: the keychain was not deleted"

with APPLE_TEAM_ID ZZZZZZZZZZ
run no-identity "$release" "${one_changed[@]}"
[ "$(status no-identity)" = 1 ] && unchanged no-identity && grep -q 'Developer ID Application' "$tmp/no-identity/log" &&
  grep -q '^security delete-keychain ' "$tmp/no-identity/calls" && ! grep -q '^codesign' "$tmp/no-identity/calls" && ok ||
  bad "no Developer ID Application identity of the team: exit $(status no-identity), want 1 and nothing signed: $(said no-identity)"

run two-identities "$release" "${all[@]}" FAKE_IDENTITIES=2
[ "$(status two-identities)" = 1 ] && unchanged two-identities && ! grep -q '^codesign' "$tmp/two-identities/calls" && ok ||
  bad "two identities of the team: exit $(status two-identities), want 1 and nothing signed: $(said two-identities)"

if [ "$failed" -ne 0 ]; then
  echo "mac-sign_test: $failed of $cases cases failed" >&2
  exit 1
fi
echo "mac-sign_test: $cases cases, each as expected"

#!/usr/bin/env bash
# mac-sign.sh signs and notarises the four macOS binaries of a release
# folder, the command line and the collector on Intel and ARM, in place,
# and writes SHA256SUMS again over the fourteen files. The release
# workflow's macOS job runs it on what make release wrote:
#
#   scripts/release/mac-sign.sh <release folder>
#
# It reads six secrets of the release workflow's environment macos-signing,
# by these names, from its own environment variables:
#
#   APPLE_DEVELOPER_ID_P12           the Developer ID Application certificate
#                                    and its private key, a .p12 in base64
#   APPLE_DEVELOPER_ID_P12_PASSWORD  the password the .p12 was exported with
#   APPLE_TEAM_ID                    the Apple team's ten-character ID
#   APPLE_NOTARY_KEY                 an App Store Connect API key, the .p8 file
#   APPLE_NOTARY_KEY_ID              that key's ten-character ID
#   APPLE_NOTARY_ISSUER_ID           the issuer ID App Store Connect shows
#
# With none of them set it signs nothing: it says so in a warning, writes
# signed=false to GITHUB_OUTPUT and leaves the folder as it was, so a
# release built before the Apple account is in place goes on, its macOS
# files unsigned. With some set and not all it stops and names the ones
# missing. With all six it imports the certificate into a keychain of its
# own, signs each binary with the hardened runtime and a secure timestamp
# by the team's one Developer ID Application identity, sends the four to
# Apple's notary service and waits for its answer. Only when Apple accepts
# them do the signed files replace the four in the folder; SHA256SUMS is
# then written again, as make release writes it, and signed=true goes to
# GITHUB_OUTPUT. The other ten files are never touched.
#
# A binary that is not an app cannot carry its notarisation ticket (only an
# app, a disk image or an installer package can be stapled), so macOS asks
# Apple for it, online, the first time a downloaded copy is opened.
#
# Exit status: 0 signed, or nothing set and nothing signed; 1 refused or
# failed, with the folder as it was.
set -euo pipefail
export LC_ALL=C

die() { echo "::error::mac-sign: $*" >&2; exit 1; }

[ $# -eq 1 ] || die "usage: mac-sign.sh <release folder>"
dir=$1
out=${GITHUB_OUTPUT:-/dev/null}
names=(APPLE_DEVELOPER_ID_P12 APPLE_DEVELOPER_ID_P12_PASSWORD APPLE_TEAM_ID
  APPLE_NOTARY_KEY APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID)
macs=(cloudarq-collect_darwin_amd64 cloudarq-collect_darwin_arm64 cloudarq_darwin_amd64 cloudarq_darwin_arm64)

given=() missing=()
for name in "${names[@]}"; do
  if [ -n "${!name:-}" ]; then given+=("$name"); else missing+=("$name"); fi
done
if [ ${#given[@]} -eq 0 ]; then
  echo "::warning::the macOS files are not signed or notarised: none of the Apple secrets ${names[*]} is set"
  echo signed=false >> "$out"
  exit 0
fi
[ ${#missing[@]} -eq 0 ] ||
  die "${missing[*]} not set, and ${given[*]} set: all six or none, so the macOS files are not signed"

[[ $APPLE_TEAM_ID =~ ^[A-Z0-9]{10}$ ]] || die "APPLE_TEAM_ID is not ten capital letters and digits, as Apple writes a team ID"
[[ $APPLE_NOTARY_KEY_ID =~ ^[A-Z0-9]{10}$ ]] || die "APPLE_NOTARY_KEY_ID is not ten capital letters and digits, as App Store Connect writes a key ID"
[[ $APPLE_NOTARY_ISSUER_ID =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
  die "APPLE_NOTARY_ISSUER_ID is not a UUID in small letters, as App Store Connect writes an issuer ID"
# The .p8 App Store Connect gives is a PEM block of a private key; the kind
# is a word of its own here so that no line of this file reads as a key.
kind=PRIVATE
[[ $APPLE_NOTARY_KEY == "-----BEGIN $kind KEY-----"* ]] ||
  die "APPLE_NOTARY_KEY is not the .p8 file App Store Connect gives, which begins with a $kind KEY line"

# The folder, before anything is made: the four macOS binaries there, and
# SHA256SUMS confirming every file it names.
for m in "${macs[@]}"; do
  [ -f "$dir/$m" ] || die "$dir holds no $m"
done
[ -f "$dir/SHA256SUMS" ] || die "$dir holds no SHA256SUMS"
if ! confirmed=$(cd "$dir" && shasum -a 256 -c SHA256SUMS 2>&1); then
  die "SHA256SUMS does not confirm $dir: $(printf '%s' "$confirmed" | grep -v ': OK$' | tr '\n' ' ')"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/mac-sign.XXXXXX")
keychain=$work/signing.keychain-db
searched=()
made_keychain=0
cleanup() {
  if [ "$made_keychain" = 1 ]; then
    security list-keychains -d user -s "${searched[@]}" > /dev/null 2>&1 || true
    security delete-keychain "$keychain" > /dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# ── the identity ───────────────────────────────────────────────────────────

password=$(openssl rand -hex 24)
printf '%s' "$APPLE_DEVELOPER_ID_P12" | openssl base64 -d -A > "$work/developer-id.p12" ||
  die "APPLE_DEVELOPER_ID_P12 is not base64"
[ -s "$work/developer-id.p12" ] || die "APPLE_DEVELOPER_ID_P12 is not base64 of a .p12 file"
while IFS= read -r line; do
  line=${line#"${line%%[![:space:]]*}"}
  line=${line#\"}
  line=${line%\"}
  [ -z "$line" ] || searched+=("$line")
done < <(security list-keychains -d user)
security create-keychain -p "$password" "$keychain"
made_keychain=1
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$work/developer-id.p12" -k "$keychain" -f pkcs12 \
  -P "$APPLE_DEVELOPER_ID_P12_PASSWORD" -T /usr/bin/codesign > /dev/null ||
  die "security could not import APPLE_DEVELOPER_ID_P12 with APPLE_DEVELOPER_ID_P12_PASSWORD"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" > /dev/null
security list-keychains -d user -s "$keychain" "${searched[@]}"
rm -f "$work/developer-id.p12"

identities=$(security find-identity -v -p codesigning "$keychain" |
  awk -v team="($APPLE_TEAM_ID)\"" 'index($0, "\"Developer ID Application: ") && substr($0, length($0) - length(team) + 1) == team { print $2 }')
count=$(printf '%s' "$identities" | grep -c . || true)
[ "$count" = 1 ] ||
  die "APPLE_DEVELOPER_ID_P12 holds $count Developer ID Application identities of team $APPLE_TEAM_ID, not one"
identity=$identities

# ── sign ───────────────────────────────────────────────────────────────────

mkdir "$work/signed"
for m in "${macs[@]}"; do
  cp "$dir/$m" "$work/signed/$m"
  codesign --force --options runtime --timestamp --keychain "$keychain" \
    --identifier "net.cloudarq.${m%%_darwin_*}" --sign "$identity" "$work/signed/$m" ||
    die "codesign could not sign $m"
  codesign --verify --strict --verbose=2 "$work/signed/$m" || die "codesign does not verify the signed $m"
  shown=$(codesign -dvv "$work/signed/$m" 2>&1)
  grep -q "^TeamIdentifier=$APPLE_TEAM_ID\$" <<< "$shown" || die "the signed $m names another team: $shown"
  grep -q '^Authority=Developer ID Application: ' <<< "$shown" || die "the signed $m is not signed by a Developer ID Application identity"
  grep -q '^Timestamp=' <<< "$shown" || die "the signed $m carries no secure timestamp"
  grep -q '^CodeDirectory .*flags=0x[0-9a-f]*(.*runtime' <<< "$shown" || die "the signed $m does not have the hardened runtime"
  echo "signed:    $m"
done

# ── notarise ───────────────────────────────────────────────────────────────

printf '%s\n' "$APPLE_NOTARY_KEY" > "$work/notary.p8"
(cd "$work/signed" && zip -q -X "$work/notarise.zip" "${macs[@]}")
notary=(--key "$work/notary.p8" --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER_ID")
echo "notarising the four files; this waits for Apple's answer"
answer=$(xcrun notarytool submit "$work/notarise.zip" "${notary[@]}" --wait --timeout 30m --output-format json) ||
  die "notarytool submit failed: $answer"
read -r id status < <(python3 -I -c '
import json, sys
a = json.loads(sys.stdin.read())
print(a.get("id", ""), a.get("status", ""))' <<< "$answer") || die "notarytool answered what is not JSON: $answer"
if [ "$status" != Accepted ]; then
  [ -z "$id" ] || xcrun notarytool log "$id" "${notary[@]}" || true
  die "Apple's notary service answered '$status' for submission $id, not Accepted; the files are not replaced"
fi
echo "notarised: submission $id, Accepted"

# ── replace, and sum again ─────────────────────────────────────────────────

for m in "${macs[@]}"; do
  cp "$work/signed/$m" "$dir/$m"
done
(cd "$dir" && for f in *; do [ "$f" = SHA256SUMS ] || shasum -a 256 -- "$f"; done) > "$work/SHA256SUMS"
mv "$work/SHA256SUMS" "$dir/SHA256SUMS"
oks=$(cd "$dir" && shasum -a 256 -c SHA256SUMS 2>&1 | grep -c ': OK$' || true)
[ "$oks" = 14 ] || die "SHA256SUMS written again confirms $oks of 14 files"
cat "$dir/SHA256SUMS"
echo signed=true >> "$out"
echo "mac-sign: the four macOS binaries are signed by team $APPLE_TEAM_ID and notarised; SHA256SUMS confirms all 14 files"

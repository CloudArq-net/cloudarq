#!/usr/bin/env bash
# environments_test.sh holds scripts/release/environments.sh to when it lets a
# release's run go on, with no network: curl is a stand-in put first on PATH,
# which answers each environment, and the refs it names, from a file in the
# shape GitHub's API gives, and records how it was called.
#
#   - it passes with both environments standing: pypi with a required
#     reviewer and v tags alone, macos-signing with v tags and main;
#   - it stops, naming the environment, when either is missing, when pypi has
#     no required reviewer (no such rule, or one with nobody in it), when
#     either takes every ref, whatever branch is protected, a ref more than
#     those or one less, and when GitHub refuses, gives no answer, or answers
#     something else;
#   - it names every problem and not only the first;
#   - the token is in no argument of any command.
#
# usage: scripts/release/environments_test.sh
set -uo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/environments_test.XXXXXX") || { echo "environments_test: mktemp failed" >&2; exit 2; }
trap 'rm -rf "$tmp"' EXIT

cases=0
failed=0
ok() { cases=$((cases + 1)); }
bad() { cases=$((cases + 1)); failed=$((failed + 1)); echo "FAIL: $*" >&2; }

mkdir -p "$tmp/fakes"
cat > "$tmp/fakes/curl" << 'EOF'
#!/usr/bin/env bash
echo "curl $*" >> "$FAKE/calls"
cat >> "$FAKE/config"
out=''
while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done
case $1 in
  https://api.github.com/repos/acme/tool/environments/*/deployment-branch-policies\?per_page=100)
    name=${1#https://api.github.com/repos/acme/tool/environments/} name=${name%%/*}.refs ;;
  https://api.github.com/repos/acme/tool/environments/*) name=${1##*/} ;;
  *) echo "asked for $1" >&2; exit 3 ;;
esac
[ ! -e "$FAKE/$name.silent" ] || exit 28
if [ -e "$FAKE/$name.json" ]; then cp "$FAKE/$name.json" "$out"; else echo '{"message":"Not Found","status":"404"}' > "$out"; fi
status=404
[ ! -e "$FAKE/$name.json" ] || status=200
[ ! -e "$FAKE/$name.status" ] || status=$(cat "$FAKE/$name.status")
printf '%s' "$status"
EOF
chmod +x "$tmp/fakes/curl"

REVIEWER='{"type":"required_reviewers","prevent_self_review":false,"reviewers":[{"type":"User","reviewer":{"login":"someone"}}]}'
NOBODY='{"type":"required_reviewers","prevent_self_review":false,"reviewers":[]}'
REFS='{"type":"branch_policy"}'
NAMED='{"protected_branches":false,"custom_branch_policies":true}'
PROTECTED='{"protected_branches":true,"custom_branch_policies":false}'
# refs <environment> <type:name>…: the refs it names.
refs() {
  local of=$1
  shift
  printf '%s\n' "$@" | jq -Rn '[inputs | select(. != "") | split(":") | {id: 1, name: .[1], type: .[0]}] | {total_count: length, branch_policies: .}' > "$FAKE/$of.refs.json"
}
environment() { printf '{"name":"%s","protection_rules":[%s],"deployment_branch_policy":%s}\n' "$1" "$2" "$3" > "$FAKE/$1.json"; }

# standing starts a case from the two environments as they must stand.
standing() {
  FAKE=$tmp/case-$cases
  export FAKE
  mkdir -p "$FAKE"
  environment pypi "$REVIEWER,$REFS" "$NAMED"
  environment macos-signing "$REFS" "$NAMED"
  refs pypi 'tag:v*'
  refs macos-signing 'tag:v*' branch:main
}
run() { said=$(PATH="$tmp/fakes:$PATH" GH_TOKEN=stand-in-token "$here/environments.sh" acme/tool 2>&1); code=$?; }
passes() { run; if [ "$code" -eq 0 ]; then ok; else bad "$1: stopped with $code: $said"; fi; }
# stops <case> <words of each problem>…: the run stops with 1 and says each of them.
stops() {
  local case=$1 want
  shift
  run
  [ "$code" -eq 1 ] || { bad "$case: exit $code, not 1: $said"; return; }
  [ "$(printf '%s\n' "$said" | grep -c '^::error::')" -eq $# ] || { bad "$case: not $# problems: $said"; return; }
  for want in "$@"; do
    case $said in *"$want"*) ;; *) bad "$case: does not say \"$want\": $said"; return ;; esac
  done
  ok
}

standing
passes "both environments with their rules"
if grep -q stand-in-token "$FAKE/calls"; then bad "the token is in curl's arguments"; else ok; fi
if [ "$(sort -u "$FAKE/config")" = 'header = "Authorization: Bearer stand-in-token"' ]; then ok; else bad "the token does not reach curl"; fi

standing; rm "$FAKE/pypi.json"
stops "no pypi" "no environment pypi"
standing; rm "$FAKE/macos-signing.json"
stops "no macos-signing" "no environment macos-signing"
standing; rm "$FAKE/pypi.json" "$FAKE/macos-signing.json"
stops "neither" "no environment pypi" "no environment macos-signing"
standing; environment pypi "$REFS" "$NAMED"
stops "pypi with no reviewers' rule" "no required reviewer"
standing; environment pypi "$NOBODY,$REFS" "$NAMED"
stops "pypi with a rule and nobody in it" "no required reviewer"
standing; environment pypi "" null
stops "pypi as GitHub makes one a job names" "pypi of acme/tool does not name the refs" "no required reviewer"
standing; environment pypi "$REVIEWER" null
stops "pypi on every ref" "pypi of acme/tool does not name the refs"
standing; environment macos-signing "" null
stops "macos-signing on every ref" "macos-signing of acme/tool does not name the refs"
standing; environment macos-signing "$REFS" "$PROTECTED"
stops "macos-signing on whatever branch is protected" "macos-signing of acme/tool does not name the refs"
standing; refs pypi 'tag:*'
stops "pypi on every tag" "pypi of acme/tool takes tag *, not tag v*"
standing; refs pypi 'tag:v*' branch:main
stops "pypi on a branch too" "pypi of acme/tool takes branch main, tag v*, not tag v*"
standing; refs pypi 'branch:v*'
stops "pypi on branches named as the tags are" "pypi of acme/tool takes branch v*, not tag v*"
standing; refs pypi ''
stops "pypi naming none" "pypi of acme/tool takes no ref, not tag v*"
standing; refs macos-signing 'tag:v*' 'branch:*'
stops "macos-signing on every branch" "macos-signing of acme/tool takes branch *, tag v*, not branch main, tag v*"
standing; refs macos-signing branch:main
stops "macos-signing without the tags" "macos-signing of acme/tool takes branch main, not branch main, tag v*"
standing; echo 403 > "$FAKE/macos-signing.refs.status"
stops "the refs refused" "the refs of the environment macos-signing of acme/tool could not be read (403)"
standing; echo '{"total_count":1}' > "$FAKE/pypi.refs.json"
stops "refs that are not there to read" "about the refs of the environment pypi of acme/tool is not one this script reads"
standing; echo 403 > "$FAKE/pypi.status"
stops "refused" "could not be read (403)"
standing; touch "$FAKE/pypi.silent"
stops "no answer" "could not be read (no answer)"
standing; echo 'not JSON' > "$FAKE/pypi.json"
stops "an answer that is not JSON" "not one this script reads"
standing; echo '{"name":"another"}' > "$FAKE/pypi.json"
stops "another environment's answer" "not one this script reads"

[ "$cases" -eq 24 ] || { echo "environments_test: $cases cases ran, not 24" >&2; exit 1; }
[ "$failed" -eq 0 ] || { echo "environments_test: $failed of $cases failed" >&2; exit 1; }
echo "environments_test: $cases cases as expected"

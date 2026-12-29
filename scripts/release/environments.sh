#!/usr/bin/env bash
# environments.sh stops a release's run unless the two environments its jobs
# name stand in the repository with their rules. A setting of the repository,
# and not a file of it, makes the pypi job wait for a person and keeps the
# Apple secrets to the refs that may read them; and GitHub makes an
# environment nobody made, with no rule, the moment a job names it. A tag
# pushed before both were made would so publish to PyPI with nobody asked.
#
# It reads, and changes nothing:
#
#   - pypi has at least one required reviewer, whose approval is the press;
#   - pypi takes v tags alone, and macos-signing v tags and main, which are
#     the refs their jobs run on: with one more, another branch or tag reaches
#     them, and with one less, the job is refused.
#
# Every problem is printed before it stops. A read that fails is a problem of
# its own, never a pass.
#
# usage: scripts/release/environments.sh <owner>/<repository>
#
# GH_TOKEN, when it is set, is the token GitHub is asked with; a public
# repository's environments are read without one too.
set -euo pipefail

repository=${1:?usage: scripts/release/environments.sh <owner>/<repository>}
answer=$(mktemp "${TMPDIR:-/tmp}/environments.XXXXXX")
trap 'rm -f "$answer"' EXIT

problems=0
problem() {
  echo "::error::$*"
  problems=$((problems + 1))
}

# ask writes GitHub's answer about $1, a path under the repository's
# environments, to $answer, and its status to $status. The token goes in on
# standard input, so it is in no process's arguments.
ask() {
  status=$({ [ -z "${GH_TOKEN:-}" ] || printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN"; } |
    curl --config - -sS --retry 3 --max-time 30 -o "$answer" -w '%{http_code}' \
      -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' \
      "https://api.github.com/repos/$repository/environments/$1") || status="no answer"
}

# check <environment> <the refs it must take>: its rules, and the refs by
# their type and name, in the order jq sorts them.
check() {
  local environment=$1 wanted=$2 taken
  ask "$environment"
  case $status in
    200) ;;
    404) problem "$repository has no environment $environment: a job that names it would make one with no rule"; return ;;
    *) problem "the environment $environment of $repository could not be read ($status), so its rules are not known"; return ;;
  esac
  if [ "$(jq -r '.name' "$answer" 2> /dev/null)" != "$environment" ]; then
    problem "GitHub's answer about the environment $environment of $repository is not one this script reads"
    return
  fi
  if [ "$environment" = pypi ]; then
    jq -e '[.protection_rules[]? | select(.type == "required_reviewers") | .reviewers[]?] | length > 0' "$answer" > /dev/null ||
      problem "the environment pypi of $repository has no required reviewer, so nobody would be asked before PyPI is written"
  fi
  if ! jq -e '.deployment_branch_policy.custom_branch_policies == true' "$answer" > /dev/null; then
    problem "the environment $environment of $repository does not name the refs it takes"
    return
  fi
  ask "$environment/deployment-branch-policies?per_page=100"
  if [ "$status" != 200 ]; then
    problem "the refs of the environment $environment of $repository could not be read ($status), so what reaches it is not known"
  elif ! taken=$(jq -er '.branch_policies | map("\(.type) \(.name)") | sort | join(", ") | if . == "" then "no ref" else . end' "$answer" 2> /dev/null); then
    problem "GitHub's answer about the refs of the environment $environment of $repository is not one this script reads"
  elif [ "$taken" != "$wanted" ]; then
    problem "the environment $environment of $repository takes $taken, not $wanted"
  fi
}

check pypi 'tag v*'
check macos-signing 'branch main, tag v*'

[ "$problems" -eq 0 ] || exit 1
echo "$repository: pypi waits for a reviewer and takes v tags alone, and macos-signing takes v tags and main"

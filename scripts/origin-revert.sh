#!/usr/bin/env bash
# Restore main after required CI fails. One revert does not chain.
# The landed subject starts with enki-automerge-revert:.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
# shellcheck disable=SC1091
source "${root}/scripts/origin-lib.sh"

if [[ -f governance/AUTOMERGE_PAUSED ]]; then
  printf 'emergency stop is engaged; revert halted\n'
  exit 0
fi

message=$(git log -1 --format='%B')
if [[ "$message" == *enki-automerge-revert:* ]]; then
  printf 'HEAD is already an automerge revert; not chaining\n'
  exit 0
fi
if git rev-parse --verify -q 'HEAD^2' >/dev/null; then
  parent_message=$(git log -1 --format='%B' 'HEAD^2')
  if [[ "$parent_message" == *enki-automerge-revert:* ]]; then
    printf 'HEAD merges an automerge revert; not chaining\n'
    exit 0
  fi
fi

if ! origin_app_configured; then
  printf 'ORIGIN_APP_PRIVATE_KEY, ORIGIN_APP_ID, or ORIGIN_INSTALLATION_ID is not configured\n' >&2
  exit 1
fi

command -v jq >/dev/null
command -v openssl >/dev/null
command -v curl >/dev/null
command -v git >/dev/null

failed_sha=$(git rev-parse HEAD)
short=$(git rev-parse --short=12 HEAD)
branch="governance/revert-${short}"
title="enki-automerge-revert: restore main after required CI failed (${short})"

if git rev-parse --verify -q 'HEAD^2' >/dev/null; then
  git -c user.name='ENKI automerge' -c user.email='automerge@users.noreply.enki.local' revert --no-edit -m 1 HEAD
else
  git -c user.name='ENKI automerge' -c user.email='automerge@users.noreply.enki.local' revert --no-edit HEAD
fi
git -c user.name='ENKI automerge' -c user.email='automerge@users.noreply.enki.local' commit --amend -m "${title}" -m "Reverts ${failed_sha}. enki-automerge-revert: ${failed_sha}"

token="$(origin_mint_token)"
owner="$(origin_owner)"
repo="$(origin_repo_name)"
remote="$(origin_git_remote)"
export ORIGIN_TOKEN="$token"
askpass=$(mktemp)
cat >"$askpass" <<'EOF'
#!/bin/sh
case "$1" in
  *Username*) printf '%s\n' "x-access-token" ;;
  *) printf '%s\n' "$ORIGIN_TOKEN" ;;
esac
EOF
chmod 700 "$askpass"
cleanup() {
  rm -f "$askpass"
}
trap cleanup EXIT

GIT_ASKPASS="$askpass" GIT_TERMINAL_PROMPT=0 \
  git push "$remote" "HEAD:refs/heads/${branch}"

settings=$(jq -r 'if .allow_squash_merge then "squash" else "merge" end' governance/merge-settings.json)
body=$(jq -n --arg title "$title" --arg sha "$failed_sha" --arg head "$branch" '{title:$title, body:("Automatic revert of "+$sha+" after required CI failed on main. enki-automerge-revert: "+$sha), head:$head, base:"main", draft:false}')

response=$(mktemp)
code=$(curl -sS -o "$response" -w '%{http_code}' -X POST -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' --data "$body" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/pulls")
if [[ "$code" != "200" && "$code" != "201" ]]; then
  printf 'opening the revert pull request returned HTTP %s\n' "$code" >&2
  cat "$response" >&2
  rm -f "$response"
  exit 1
fi
revert_number=$(jq -r '.number' <"$response")
revert_sha=$(jq -r '.version.headSha // .head.sha' <"$response")
rm -f "$response"
if [[ -z "$revert_number" || -z "$revert_sha" || "$revert_sha" == "null" ]]; then
  printf 'revert pull request did not return a number and head sha\n' >&2
  exit 1
fi

payload=$(jq -n --arg sha "$revert_sha" --arg method "$settings" '{expectedHeadSha:$sha, mergeMethod:$method}')
merge_body=$(mktemp)
code=$(curl -sS -o "$merge_body" -w '%{http_code}' -X POST -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' --data "$payload" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/pulls/${revert_number}/merge")
if [[ "$code" != "200" ]]; then
  printf 'revert merge refused with HTTP %s\n' "$code" >&2
  cat "$merge_body" >&2
  rm -f "$merge_body"
  exit 1
fi
jq -r '"reverted \(.mergeCommitSha // "unknown")"' <"$merge_body"
rm -f "$merge_body"

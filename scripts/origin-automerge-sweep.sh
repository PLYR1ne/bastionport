#!/usr/bin/env bash
# Offer every open non-draft pull request to origin-automerge.sh.
# Quorum is unchanged: two non-author PASS or PASS WITH NOTES verdicts on
# the current head, and no unresolved BLOCK. When that holds and the pull
# request is still open, print one unmerged-with-quorum line and exit 2
# so a notifier can post it. Exit 1 when the sweep itself fails. Exit 0
# when every evaluated pull request merged or is still short of quorum.
# This script does not post to Slack.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
# shellcheck disable=SC1091
source "${root}/scripts/origin-lib.sh"

sweep_summary() {
  printf 'sweep: evaluated=%s merged=%s unmerged-with-quorum=%s\n' "$1" "$2" "$3"
}

if ! origin_app_configured; then
  printf 'decision: wait\n'
  printf 'reason: ORIGIN_APP_PRIVATE_KEY, ORIGIN_APP_ID, or ORIGIN_INSTALLATION_ID is not configured\n'
  sweep_summary 0 0 0
  exit 0
fi

command -v jq >/dev/null
command -v curl >/dev/null

owner="$(origin_owner)"
repo="$(origin_repo_name)"
token="$(origin_mint_token)"

items='[]'
page=""
page_number=0
while [[ "$page_number" -lt 10 ]]; do
  url="https://api.cursor.com/v1/origin/repos/${owner}/${repo}/pulls?state=open&pageSize=100"
  if [[ -n "$page" ]]; then
    encoded=$(jq -rn --arg token "$page" '$token | @uri')
    url="${url}&pageToken=${encoded}"
  fi
  body=$(mktemp)
  code=$(curl -sS -o "$body" -w '%{http_code}' -H "Authorization: Bearer ${token}" "$url") # https://api.cursor.com/v1/origin/repos/
  if [[ "$code" != "200" ]]; then
    printf 'listing open pull requests returned HTTP %s\n' "$code" >&2
    cat "$body" >&2
    rm -f "$body"
    exit 1
  fi
  items=$(jq -c --argjson items "$items" '$items + (.pullRequests // [])' <"$body")
  page=$(jq -r 'if (.nextPageToken // "") != "" then .nextPageToken else empty end' <"$body")
  rm -f "$body"
  [[ -z "$page" ]] && break
  page_number=$((page_number + 1))
done
if [[ -n "$page" ]]; then
  printf 'listing open pull requests stopped after 10 pages\n' >&2
  exit 1
fi

evaluated=0
merged_count=0
stuck=0
errors=0

while IFS= read -r row; do
  [[ -z "$row" ]] && continue
  number=$(jq -r '.number // empty' <<<"$row")
  draft=$(jq -r 'if .draft == true then "true" else "false" end' <<<"$row")
  state=$(jq -r '.state // empty' <<<"$row")
  merged_flag=$(jq -r 'if .merged == true then "true" else "false" end' <<<"$row")
  sha=$(jq -r '.head.sha // empty' <<<"$row" | tr '[:upper:]' '[:lower:]')
  if [[ ! "$number" =~ ^[0-9]+$ ]]; then
    printf 'sweep: skip row with no pull request number\n' >&2
    continue
  fi
  if [[ "$state" != "open" || "$merged_flag" == "true" ]]; then
    printf 'sweep: skip pr=%s state=%s\n' "$number" "${state:-unknown}"
    continue
  fi
  if [[ "$draft" == "true" ]]; then
    printf 'sweep: skip draft pr=%s\n' "$number"
    continue
  fi
  evaluated=$((evaluated + 1))
  printf 'sweep: evaluate pr=%s head=%s\n' "$number" "${sha:-unknown}"
  set +e
  output=$(PR_NUMBER="$number" bash "${root}/scripts/origin-automerge.sh" 2>&1)
  status=$?
  set -e
  printf '%s\n' "$output"
  current="${sha:-unknown}"
  quorum=""
  reasons=""
  refused=""
  merged_line=false
  while IFS= read -r line; do
    case "$line" in
      "quorum: met") quorum="met" ;;
      "quorum: unmet") quorum="unmet" ;;
      "reason: "*)
        reason="${line#reason: }"
        if [[ -z "$reasons" ]]; then
          reasons="$reason"
        else
          reasons="${reasons}; ${reason}"
        fi
        ;;
      "merge refused with HTTP "*)
        refused="${line#merge refused with HTTP }"
        ;;
      "merged "*) merged_line=true ;;
      "pull request "*)
        if [[ "$line" =~ ^pull\ request\ [0-9]+\ current\ head\ ([0-9a-f]{40}) ]]; then
          current="${BASH_REMATCH[1]}"
        fi
        ;;
    esac
  done <<<"$output"
  if [[ -n "$refused" ]]; then
    if [[ -z "$reasons" ]]; then
      reasons="merge refused with HTTP ${refused}"
    else
      reasons="${reasons}; merge refused with HTTP ${refused}"
    fi
  fi
  if [[ "$merged_line" == true ]]; then
    merged_count=$((merged_count + 1))
    printf 'sweep: merged pr=%s head=%s\n' "$number" "$current"
  elif [[ "$quorum" == "met" ]]; then
    stuck=$((stuck + 1))
    printf 'unmerged-with-quorum: pr=%s head=%s reason=%s\n' "$number" "$current" "${reasons:-merge did not complete}"
  elif [[ "$status" -ne 0 ]]; then
    errors=$((errors + 1))
    printf 'sweep: error pr=%s exit=%s\n' "$number" "$status" >&2
  else
    printf 'sweep: waiting pr=%s head=%s\n' "$number" "$current"
  fi
done < <(jq -c '.[]' <<<"$items")

sweep_summary "$evaluated" "$merged_count" "$stuck"
if [[ "$errors" -ne 0 ]]; then
  exit 1
fi
if [[ "$stuck" -ne 0 ]]; then
  exit 2
fi
exit 0

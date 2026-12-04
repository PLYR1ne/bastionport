#!/usr/bin/env bash
# Attribute rostered council reviews to governance/verdicts/pr-<n>.json.
# The file is written in the job workspace. It is not committed: a commit
# cannot contain its own SHA, and the gate requires that SHA.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "${root}/scripts/origin-lib.sh"

council_origin_pages() {
  local token="$1" base="$2" key="$3"
  local page="" items='[]' body code page_number=0
  while [[ "$page_number" -lt 10 ]]; do
    local url="${base}?pageSize=100"
    if [[ -n "$page" ]]; then
      local encoded
      encoded=$(jq -rn --arg token "$page" '$token | @uri')
      url="${url}&pageToken=${encoded}"
    fi
    body=$(mktemp)
    code=$(curl -sS -o "$body" -w '%{http_code}' -H "Authorization: Bearer ${token}" "$url") # https://api.cursor.com/v1/origin/repos/
    if [[ "$code" == "403" || "$code" == "401" ]]; then
      rm -f "$body"
      printf 'NOTICE: listing %s returned HTTP %s\n' "$key" "$code" >&2
      printf '[]\n'
      return 0
    fi
    if [[ "$code" != "200" ]]; then
      printf 'listing %s returned HTTP %s\n' "$key" "$code" >&2
      cat "$body" >&2
      rm -f "$body"
      return 1
    fi
    items=$(jq -c --argjson items "$items" --arg key "$key" '$items + (.[$key] // [])' <"$body")
    page=$(jq -r '.nextPageToken // empty' <"$body")
    rm -f "$body"
    [[ -z "$page" ]] && break
    page_number=$((page_number + 1))
  done
  printf '%s\n' "$items"
}

council_origin_items() {
  local token="$1" owner="$2" repo="$3" pr_number="$4"
  local comments reviews
  comments="$(council_origin_pages "$token" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/pulls/${pr_number}/comments" comments)"
  reviews="$(council_origin_pages "$token" "https://api.cursor.com/v1/origin/repos/${owner}/${repo}/pulls/${pr_number}/reviews" reviews)"
  jq -cn --argjson comments "$comments" --argjson reviews "$reviews" '
    def author_id:
      [.author.user.id, .author.app.id, .author.serviceAccount.id, .user.id, .authorId]
      | map(select(type == "string" and length > 0))
      | .[0] // "";
    def stamp: .createdAt // .created_at // .submittedAt // .submitted_at // "";
    [($comments + $reviews)[]
      | {author_id: author_id, body: (.body // ""), at: stamp}
      | select(.author_id != "" and .body != "")]
    | sort_by(.at)
  '
}

council_slack_items() {
  local channel="$1"
  local cursor="" messages='[]' body page_number=0
  while [[ "$page_number" -lt 5 ]]; do
    local url="https://slack.com/api/conversations.history?channel=${channel}&limit=200"
    if [[ -n "$cursor" ]]; then
      local encoded
      encoded=$(jq -rn --arg token "$cursor" '$token | @uri')
      url="${url}&cursor=${encoded}"
    fi
    body=$(curl -fsS -H "Authorization: Bearer ${SLACK_BOT_TOKEN}" "$url") # https://slack.com/api/conversations.history
    if [[ "$(jq -r '.ok' <<<"$body")" != "true" ]]; then
      printf 'Slack conversations.history failed: %s\n' "$(jq -r '.error // "unknown"' <<<"$body")" >&2
      return 1
    fi
    messages=$(jq -c --argjson messages "$messages" '$messages + (.messages // [])' <<<"$body")
    cursor=$(jq -r '.response_metadata.next_cursor // empty' <<<"$body")
    [[ -z "$cursor" ]] && break
    page_number=$((page_number + 1))
  done
  jq -c '
    [.[] | {user: (.user // ""), text: (.text // ""), ts: (.ts // "")}
      | select(.user != "" and .text != "")]
    | sort_by(.ts)
  ' <<<"$messages"
}

pr_number="${PR_NUMBER:-}"
head_sha="${COUNCIL_HEAD_SHA:-}"
if [[ ! "$pr_number" =~ ^[0-9]+$ || -z "$head_sha" ]]; then
  printf 'council-collect requires PR_NUMBER and COUNCIL_HEAD_SHA\n' >&2
  exit 1
fi

roster="${root}/governance/council.json"
if [[ ! -f "$roster" ]]; then
  printf 'governance/council.json is missing\n' >&2
  exit 1
fi
channel=$(jq -er '.channel' "$roster")

owner="$(origin_owner)"
repo="$(origin_repo_name)"
origin_items='[]'
if origin_app_configured; then
  if review_token="$(origin_mint_review_token)"; then
    origin_items="$(council_origin_items "$review_token" "$owner" "$repo" "$pr_number")"
  else
    printf 'NOTICE: Origin did not mint a review token. Grant repository:pull_requests:reviews:read so council comments count. Slack messages still count when SLACK_BOT_TOKEN is set.\n' >&2
  fi
else
  printf 'NOTICE: Origin app credentials are unset. Origin council comments are not read.\n' >&2
fi

slack_items='[]'
if [[ -n "${SLACK_BOT_TOKEN:-}" ]]; then
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    printf '::add-mask::%s\n' "$SLACK_BOT_TOKEN" >&2
  fi
  slack_items="$(council_slack_items "$channel")"
else
  printf 'NOTICE: SLACK_BOT_TOKEN is unset. Slack #enki-build verdicts are not read. Automerge waits; this is not a failure.\n' >&2
fi

sources=$(mktemp)
jq -n \
  --argjson pull_request "$pr_number" \
  --arg head_sha "$head_sha" \
  --arg author "${COUNCIL_AUTHOR:-}" \
  --slurpfile roster "$roster" \
  --argjson origin "$origin_items" \
  --argjson slack "$slack_items" \
  '{
    schema: "enki.council-sources/v1",
    pull_request: $pull_request,
    head_sha: $head_sha,
    author: $author,
    roster: $roster[0],
    origin: $origin,
    slack: $slack
  }' >"$sources"

mkdir -p "${root}/governance/verdicts"
out="${root}/governance/verdicts/pr-${pr_number}.json"
cargo run -q -p guardian -- council --file "$sources" >"$out"
rm -f "$sources"
printf 'wrote %s\n' "$out" >&2
